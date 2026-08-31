#include "dryc/transaction_audit.hpp"

#include "dryc/canonical.hpp"
#include "dryc/graph.hpp"
#include "dryc/state.hpp"
#include "dryc/token_index.hpp"
#include "dryc/transaction.hpp"

#include <algorithm>
#include <fstream>
#include <iomanip>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string_view>
#include <system_error>
#include <vector>

namespace dryc {
namespace {

std::filesystem::path project_root(const std::filesystem::path &root) {
    std::error_code ec;
    if (std::filesystem::is_regular_file(root, ec)) return root.parent_path();
    return root;
}

std::string escape_json(std::string_view text) {
    std::string out;
    for (const char ch : text) {
        switch (ch) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(ch); break;
        }
    }
    return out;
}

std::optional<std::filesystem::path> first_existing(
    const std::vector<std::filesystem::path> &directories,
    const std::string &name) {
    std::error_code ec;
    for (const auto &directory : directories) {
        const auto path = directory / name;
        if (std::filesystem::is_regular_file(path, ec)) return path;
        ec.clear();
    }
    return std::nullopt;
}

bool validate_evidence(const std::filesystem::path &path, const std::string &transaction_id) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return false;
    const std::string text((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    if (text.find("\"schema\":\"dryc.project-transaction.v2\"") == std::string::npos &&
        text.find("\"schema\":\"dryc.project-transaction.v3\"") == std::string::npos &&
        text.find("\"schema\":\"dryc.project-transaction.v4\"") == std::string::npos &&
        text.find("\"schema\":\"dryc.project-transaction.v5\"") == std::string::npos) return false;
    return text.find("\"transaction_id\":\"" + transaction_id + "\"") != std::string::npos;
}

std::size_t file_bytes(const std::filesystem::path &path) {
    std::error_code ec;
    const auto bytes = std::filesystem::file_size(path, ec);
    return ec ? 0 : static_cast<std::size_t>(bytes);
}

void add_issue(TransactionAuditReport &report, std::string severity, std::string code,
               const std::filesystem::path &path, std::string detail) {
    report.issues.push_back(TransactionAuditIssue{
        std::move(severity), std::move(code), path, std::move(detail)});
}

struct StoreSpec {
    std::vector<std::filesystem::path> directories;
    std::string extension;
};

void collect_files(const StoreSpec &store, std::vector<std::filesystem::path> &files) {
    std::error_code ec;
    for (const auto &directory : store.directories) {
        if (!std::filesystem::is_directory(directory, ec)) { ec.clear(); continue; }
        for (const auto &entry : std::filesystem::directory_iterator(directory, ec)) {
            if (ec) break;
            if (!entry.is_regular_file(ec)) { ec.clear(); continue; }
            if (!store.extension.empty() && entry.path().extension() != store.extension) continue;
            files.push_back(entry.path());
        }
        ec.clear();
    }
}

std::string audit_json_body(const TransactionAuditReport &report) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"" << report.schema << "\",\n"
        << "  \"root\":\"" << escape_json(report.root.string()) << "\",\n"
        << "  \"healthy\":" << (report.healthy() ? "true" : "false") << ",\n"
        << "  \"gc_safe\":" << (report.gc_safe ? "true" : "false") << ",\n"
        << "  \"durability\":\"" << escape_json(transaction_durability_status()) << "\",\n"
        << "  \"current\":{\"pointer_present\":" << (report.current_pointer_present ? "true" : "false")
        << ",\"pointer_valid\":" << (report.current_pointer_valid ? "true" : "false")
        << ",\"manifest_valid\":" << (report.current_manifest_valid ? "true" : "false")
        << ",\"transaction_id\":\"" << escape_json(report.current_transaction_id) << "\"},\n"
        << "  \"manifests\":{\"total\":" << report.manifests_total
        << ",\"valid\":" << report.manifests_valid << ",\"invalid\":" << report.manifests_invalid << "},\n"
        << "  \"generations\":{\"referenced\":" << report.referenced_generations
        << ",\"present\":" << report.generations_present
        << ",\"valid\":" << report.generations_valid
        << ",\"missing\":" << report.generations_missing
        << ",\"corrupt\":" << report.generations_corrupt
        << ",\"unreachable\":" << report.unreachable_generations
        << ",\"unreachable_bytes\":" << report.unreachable_bytes << "},\n"
        << "  \"unreachable_paths\":[";
    for (std::size_t i = 0; i < report.unreachable_paths.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(report.unreachable_paths[i].string()) << '"';
    }
    out << "],\n  \"issues\":[";
    for (std::size_t i = 0; i < report.issues.size(); ++i) {
        if (i) out << ',';
        const auto &issue = report.issues[i];
        out << "{\"severity\":\"" << escape_json(issue.severity)
            << "\",\"code\":\"" << escape_json(issue.code)
            << "\",\"path\":\"" << escape_json(issue.path.string())
            << "\",\"detail\":\"" << escape_json(issue.detail) << "\"}";
    }
    out << "]\n}";
    return out.str();
}

} // namespace

bool TransactionAuditReport::healthy() const {
    return std::none_of(issues.begin(), issues.end(), [](const TransactionAuditIssue &issue) {
        return issue.severity == "error";
    });
}

TransactionAuditReport audit_intelligence_store(const std::filesystem::path &root) {
    TransactionAuditReport report;
    report.root = project_root(root);
    const auto state = state_directory(report.root);
    const auto intelligence = intelligence_directory(report.root);
    const auto pointer_path = intelligence / "current";

    std::string current_filename;
    {
        std::ifstream pointer(pointer_path);
        if (pointer) {
            report.current_pointer_present = true;
            std::getline(pointer, current_filename);
            if (!current_filename.empty() && current_filename.find('/') == std::string::npos &&
                current_filename.find('\\') == std::string::npos) {
                report.current_pointer_valid = true;
            } else {
                add_issue(report, "error", "current-pointer-invalid", pointer_path,
                          "current pointer does not name a safe manifest file");
            }
        }
    }

    std::vector<std::filesystem::path> manifest_paths;
    std::error_code ec;
    if (std::filesystem::is_directory(intelligence, ec)) {
        for (const auto &entry : std::filesystem::directory_iterator(intelligence, ec)) {
            if (ec) break;
            if (entry.is_regular_file(ec) && entry.path().extension() == ".txn") {
                manifest_paths.push_back(entry.path());
            }
            ec.clear();
        }
    }
    std::sort(manifest_paths.begin(), manifest_paths.end());
    report.manifests_total = manifest_paths.size();

    const std::vector<std::filesystem::path> retrieval_dirs{
        state / "cache" / "retrieval-v2"};
    const std::vector<std::filesystem::path> canonical_dirs{
        state / "cache" / "canonical-v9", state / "cache" / "canonical-v8"};
    const std::vector<std::filesystem::path> graph_dirs{
        state / "graph-v6", state / "graph-v5", state / "graph-v4", state / "graph-v3"};
    const std::vector<std::filesystem::path> evidence_dirs{
        state / "transactions-v2"};

    std::set<std::string> referenced_retrieval;
    std::set<std::string> referenced_canonical;
    std::set<std::string> referenced_graph;
    std::set<std::string> referenced_evidence;

    for (const auto &path : manifest_paths) {
        const auto manifest = load_intelligence_manifest_file(path);
        if (!manifest) {
            ++report.manifests_invalid;
            add_issue(report, path.filename() == current_filename ? "error" : "warning",
                      "manifest-invalid", path, "manifest checksum/schema validation failed");
            continue;
        }
        ++report.manifests_valid;
        if (path.filename() == current_filename) {
            report.current_manifest_valid = true;
            report.current_transaction_id = manifest->transaction_id;
        }
        if (!manifest->retrieval_generation.empty()) referenced_retrieval.insert(manifest->retrieval_generation);
        if (!manifest->canonical_generation.empty()) referenced_canonical.insert(manifest->canonical_generation);
        referenced_graph.insert(manifest->graph_generation);
        if (!manifest->evidence_generation.empty()) referenced_evidence.insert(manifest->evidence_generation);

        const auto check_generation = [&](const std::vector<std::filesystem::path> &dirs,
                                          const std::string &name,
                                          std::string_view kind,
                                          const auto &validator) {
            if (name.empty()) return;
            ++report.referenced_generations;
            const auto found = first_existing(dirs, name);
            if (!found) {
                ++report.generations_missing;
                add_issue(report, "error", std::string(kind) + "-missing", dirs.front() / name,
                          "manifest references a generation that is not present");
                return;
            }
            if (!validator(*found)) {
                ++report.generations_corrupt;
                add_issue(report, "error", std::string(kind) + "-corrupt", *found,
                          "referenced generation failed integrity validation");
                return;
            }
            ++report.generations_valid;
        };

        check_generation(retrieval_dirs, manifest->retrieval_generation, "retrieval",
                         [](const auto &p) { return validate_token_retrieval_generation(p); });
        check_generation(canonical_dirs, manifest->canonical_generation, "canonical",
                         [](const auto &p) { return validate_canonical_generation(p); });
        check_generation(graph_dirs, manifest->graph_generation, "graph",
                         [](const auto &p) { return validate_project_graph_generation(p); });
        check_generation(evidence_dirs, manifest->evidence_generation, "evidence",
                         [&](const auto &p) { return validate_evidence(p, manifest->transaction_id); });
    }

    if (report.current_pointer_present && report.current_pointer_valid && !report.current_manifest_valid) {
        add_issue(report, "error", "current-manifest-missing-or-invalid", intelligence / current_filename,
                  "current pointer does not resolve to a valid manifest");
    }
    if (!report.current_pointer_present && report.manifests_total != 0) {
        add_issue(report, "warning", "current-pointer-missing", pointer_path,
                  "transaction manifests exist but no committed current pointer is present");
    }

    std::vector<std::filesystem::path> generation_files;
    collect_files(StoreSpec{retrieval_dirs, ".idx"}, generation_files);
    collect_files(StoreSpec{canonical_dirs, ".idx"}, generation_files);
    collect_files(StoreSpec{graph_dirs, ".idx"}, generation_files);
    collect_files(StoreSpec{evidence_dirs, ".json"}, generation_files);
    report.generations_present = generation_files.size();

    // A malformed manifest could contain references we cannot safely recover.
    // In that case nothing is "proven unreachable" and GC must refuse mutation.
    report.gc_safe = report.manifests_invalid == 0 && report.current_pointer_valid &&
                     report.current_manifest_valid && report.manifests_valid > 0;
    if (report.gc_safe) {
        for (const auto &path : generation_files) {
            const auto filename = path.filename().string();
            const auto parent = path.parent_path();
            bool reachable = false;
            if (std::find(retrieval_dirs.begin(), retrieval_dirs.end(), parent) != retrieval_dirs.end()) {
                reachable = referenced_retrieval.contains(filename);
            } else if (std::find(canonical_dirs.begin(), canonical_dirs.end(), parent) != canonical_dirs.end()) {
                reachable = referenced_canonical.contains(filename);
            } else if (std::find(graph_dirs.begin(), graph_dirs.end(), parent) != graph_dirs.end()) {
                reachable = referenced_graph.contains(filename);
            } else if (std::find(evidence_dirs.begin(), evidence_dirs.end(), parent) != evidence_dirs.end()) {
                reachable = referenced_evidence.contains(filename);
            }
            if (!reachable) {
                ++report.unreachable_generations;
                report.unreachable_bytes += file_bytes(path);
                report.unreachable_paths.push_back(path);
            }
        }
        std::sort(report.unreachable_paths.begin(), report.unreachable_paths.end());
    } else if (!generation_files.empty()) {
        add_issue(report, "warning", "gc-withheld", state,
                  "reachability is not provable while manifest/current-pointer integrity is incomplete");
    }
    return report;
}

TransactionCompactionReport compact_intelligence_store(const std::filesystem::path &root,
                                                        std::size_t retain,
                                                        bool apply) {
    TransactionCompactionReport result;
    result.root = project_root(root);
    result.retain = retain;
    result.requested_apply = apply;
    std::optional<IntelligenceWriteLock> writer_lock;
    if (apply) writer_lock.emplace(result.root);
    result.before = audit_intelligence_store(result.root);
    if (retain == 0 || !result.before.gc_safe) {
        result.refused = true;
        result.after = result.before;
        return result;
    }

    const auto intelligence = intelligence_directory(result.root);
    std::map<std::string, std::filesystem::path> paths;
    std::map<std::string, IntelligenceManifest> manifests;
    std::error_code ec;
    for (const auto &entry : std::filesystem::directory_iterator(intelligence, ec)) {
        if (ec) break;
        if (!entry.is_regular_file(ec) || entry.path().extension() != ".txn") { ec.clear(); continue; }
        const auto manifest = load_intelligence_manifest_file(entry.path());
        if (!manifest) { result.refused = true; result.after = result.before; return result; }
        paths[manifest->transaction_id] = entry.path();
        manifests[manifest->transaction_id] = *manifest;
        ec.clear();
    }

    const auto current = load_current_intelligence_manifest(result.root);
    if (!current) { result.refused = true; result.after = result.before; return result; }
    std::set<std::string> keep;
    std::string id = current->transaction_id;
    for (std::size_t count = 0; count < retain && !id.empty(); ++count) {
        const auto found = manifests.find(id);
        if (found == manifests.end()) break; // an intentionally compacted/legacy history boundary
        if (!keep.insert(id).second) { result.refused = true; result.after = result.before; return result; }
        id = found->second.parent_transaction_id;
    }
    if (!keep.contains(current->transaction_id)) { result.refused = true; result.after = result.before; return result; }

    for (const auto &[transaction_id, path] : paths) {
        if (!keep.contains(transaction_id)) result.pruned_manifests.push_back(path);
    }
    std::sort(result.pruned_manifests.begin(), result.pruned_manifests.end());
    result.manifests_pruned = result.pruned_manifests.size();
    if (!apply) { result.after = result.before; return result; }

    // Crash-safe ordering: prune historical roots first.  A crash before the
    // subsequent generation GC leaks harmless immutable files, never a dangling
    // current manifest.
    for (const auto &path : result.pruned_manifests) {
        if (path.filename() == current->transaction_id + ".txn") {
            result.refused = true; result.after = audit_intelligence_store(result.root); return result;
        }
        std::filesystem::remove(path, ec);
        if (ec) { result.refused = true; result.after = audit_intelligence_store(result.root); return result; }
    }
    const auto gc_before = audit_intelligence_store(result.root);
    if (!gc_before.gc_safe) {
        result.refused = true;
        result.after = gc_before;
        return result;
    }
    for (const auto &path : gc_before.unreachable_paths) {
        const auto bytes = file_bytes(path);
        if (std::filesystem::remove(path, ec)) {
            ++result.generation_files_removed;
            result.generation_bytes_removed += bytes;
        }
        if (ec) {
            result.refused = true;
            result.after = audit_intelligence_store(result.root);
            return result;
        }
    }
    result.applied = true;
    result.after = audit_intelligence_store(result.root);
    return result;
}

TransactionGcReport garbage_collect_intelligence_store(const std::filesystem::path &root,
                                                        bool apply) {
    TransactionGcReport result;
    result.root = project_root(root);
    result.requested_apply = apply;
    std::optional<IntelligenceWriteLock> writer_lock;
    if (apply) writer_lock.emplace(result.root);
    result.before = audit_intelligence_store(result.root);
    if (!apply) {
        result.after = result.before;
        return result;
    }
    if (!result.before.gc_safe) {
        result.refused = true;
        result.after = result.before;
        return result;
    }

    std::error_code ec;
    for (const auto &path : result.before.unreachable_paths) {
        const auto bytes = file_bytes(path);
        if (std::filesystem::remove(path, ec)) {
            ++result.files_removed;
            result.bytes_removed += bytes;
            result.removed_paths.push_back(path);
        }
        ec.clear();
    }
    result.applied = true;
    result.after = audit_intelligence_store(result.root);
    return result;
}

std::string transaction_audit_json(const TransactionAuditReport &report) {
    return audit_json_body(report);
}

std::string transaction_gc_json(const TransactionGcReport &report) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"" << report.schema << "\",\n"
        << "  \"root\":\"" << escape_json(report.root.string()) << "\",\n"
        << "  \"requested_apply\":" << (report.requested_apply ? "true" : "false") << ",\n"
        << "  \"applied\":" << (report.applied ? "true" : "false") << ",\n"
        << "  \"refused\":" << (report.refused ? "true" : "false") << ",\n"
        << "  \"files_removed\":" << report.files_removed << ",\n"
        << "  \"bytes_removed\":" << report.bytes_removed << ",\n"
        << "  \"removed_paths\":[";
    for (std::size_t i = 0; i < report.removed_paths.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(report.removed_paths[i].string()) << '"';
    }
    out << "],\n  \"before\":" << audit_json_body(report.before)
        << ",\n  \"after\":" << audit_json_body(report.after) << "\n}";
    return out.str();
}


std::string transaction_compaction_json(const TransactionCompactionReport &report) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"" << report.schema << "\",\n"
        << "  \"root\":\"" << escape_json(report.root.string()) << "\",\n"
        << "  \"retain\":" << report.retain << ",\n"
        << "  \"requested_apply\":" << (report.requested_apply ? "true" : "false") << ",\n"
        << "  \"applied\":" << (report.applied ? "true" : "false") << ",\n"
        << "  \"refused\":" << (report.refused ? "true" : "false") << ",\n"
        << "  \"manifests_pruned\":" << report.manifests_pruned << ",\n"
        << "  \"generation_files_removed\":" << report.generation_files_removed << ",\n"
        << "  \"generation_bytes_removed\":" << report.generation_bytes_removed << ",\n"
        << "  \"pruned_manifests\":[";
    for (std::size_t i = 0; i < report.pruned_manifests.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(report.pruned_manifests[i].string()) << '"';
    }
    out << "],\n  \"before\":" << audit_json_body(report.before)
        << ",\n  \"after\":" << audit_json_body(report.after) << "\n}";
    return out.str();
}

} // namespace dryc
