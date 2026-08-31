#include "dryc/intelligence.hpp"
#include "dryc/graph.hpp"
#include "dryc/report.hpp"
#include "dryc/transaction.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string_view>

namespace dryc {
namespace {

std::filesystem::path project_root(const std::filesystem::path &root) {
    if (std::filesystem::is_regular_file(root)) return root.parent_path();
    return root;
}

std::filesystem::path history_directory(const std::filesystem::path &root) {
    return project_root(root) / ".dryc" / "findings-v1";
}

std::string escape_json(std::string_view text) {
    std::string out;
    out.reserve(text.size());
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

std::vector<std::string> split_tabs(std::string_view line) {
    std::vector<std::string> fields;
    std::size_t begin = 0;
    for (;;) {
        const std::size_t end = line.find('\t', begin);
        if (end == std::string_view::npos) {
            fields.emplace_back(line.substr(begin));
            return fields;
        }
        fields.emplace_back(line.substr(begin, end - begin));
        begin = end + 1;
    }
}

void append_entry(const std::filesystem::path &root,
                  const std::string &key,
                  const FindingHistoryEntry &entry) {
    if (key.empty()) return;
    const auto directory = history_directory(root);
    std::error_code ec;
    std::filesystem::create_directories(directory, ec);
    if (ec) return;

    std::ofstream output(directory / (key + ".log"), std::ios::app);
    if (!output) return;
    output << entry.run_id << '\t'
           << entry.created_utc << '\t'
           << entry.state << '\t'
           << entry.fingerprint << '\t'
           << entry.kind << '\t'
           << std::setprecision(17) << entry.confidence << '\t'
           << entry.occurrences << '\t'
           << entry.estimated_removable_lines << '\n';
}

std::map<std::string, std::string> snapshot_identity_map(const RunSnapshot &snapshot) {
    std::map<std::string, std::string> result;
    const std::size_t count = std::min(snapshot.candidate_fingerprints.size(),
                                       snapshot.candidate_correspondence_keys.size());
    for (std::size_t i = 0; i < count; ++i) {
        result[snapshot.candidate_correspondence_keys[i]] = snapshot.candidate_fingerprints[i];
    }
    return result;
}

} // namespace

ProjectMemoryStatus inspect_project_memory(const std::filesystem::path &root) {
    ProjectMemoryStatus status;
    status.root = project_root(root);
    const auto state = status.root / ".dryc";

    const auto count_files = [](const std::filesystem::path &directory,
                                std::string_view extension,
                                std::size_t *bytes) {
        std::size_t count = 0;
        std::error_code ec;
        if (!std::filesystem::exists(directory, ec)) return count;
        for (const auto &entry : std::filesystem::directory_iterator(directory, ec)) {
            if (ec) break;
            if (!entry.is_regular_file(ec)) continue;
            if (!extension.empty() && entry.path().extension() != extension) continue;
            ++count;
            if (bytes != nullptr) *bytes += static_cast<std::size_t>(entry.file_size(ec));
            ec.clear();
        }
        return count;
    };

    status.token_shards = count_files(state / "cache" / "tokens-v1", ".tok",
                                      &status.token_cache_bytes);
    status.anchor_shards = count_files(state / "cache" / "anchors-v2", ".anc",
                                       &status.anchor_cache_bytes);
    {
        std::error_code retrieval_ec;
        const auto retrieval = current_retrieval_generation_path(status.root);
        status.retrieval_generation_available = std::filesystem::is_regular_file(retrieval, retrieval_ec);
        if (status.retrieval_generation_available) {
            status.retrieval_generation_bytes = static_cast<std::size_t>(std::filesystem::file_size(retrieval, retrieval_ec));
            if (retrieval_ec) status.retrieval_generation_bytes = 0;
        }
    }
    status.graph_generations = count_files(state / "graph-v6", ".idx", nullptr);
    if (status.graph_generations == 0) status.graph_generations = count_files(state / "graph-v4", ".idx", nullptr);
    if (status.graph_generations == 0) status.graph_generations = count_files(state / "graph-v3", ".idx", nullptr);
    if (status.graph_generations == 0) status.graph_generations = count_files(state / "graph-v2", ".idx", nullptr);
    status.project_transactions = count_files(state / "transactions-v2", ".json", nullptr);
    if (status.project_transactions == 0) status.project_transactions = count_files(state / "transactions-v1", ".json", nullptr);
    status.canonical_generations = count_files(state / "cache" / "canonical-v9", ".idx", nullptr);
    if (status.canonical_generations == 0) status.canonical_generations = count_files(state / "cache" / "canonical-v8", ".idx", nullptr);
    status.intelligence_manifests = count_files(state / "intelligence-v1", ".txn", nullptr);
    if (const auto manifest = load_current_intelligence_manifest(status.root); manifest) {
        status.current_transaction_id = manifest->transaction_id;
    }
    status.window_shards = count_files(state / "cache" / "windows-v3", ".win",
                                       &status.window_cache_bytes);
    status.semantic_shards = count_files(state / "cache" / "semantic-v1", ".sem",
                                         &status.semantic_cache_bytes);
    status.mission_contracts = count_files(state / "missions-v1", ".state", nullptr);
    const auto graph = inspect_project_graph(root);
    status.project_graph_available = graph.available;
    status.project_graph_fresh = graph.fresh;
    if (graph.available) {
        std::error_code graph_ec;
        status.project_graph_bytes = static_cast<std::size_t>(std::filesystem::file_size(graph.path, graph_ec));
        if (graph_ec) status.project_graph_bytes = 0;
    }
    {
        std::ifstream active(state / "active-mission");
        std::getline(active, status.active_mission_id);
    }
    status.finding_journals = count_files(state / "findings-v1", ".log", nullptr);
    status.evidence_files = count_files(state / "evidence", ".json", nullptr);
    status.run_files = count_files(state / "runs", ".json", nullptr);
    if (const auto latest = load_latest_run(root)) status.latest_run_id = latest->run_id;
    if (const auto baseline = load_baseline(root)) status.baseline_run_id = baseline->run_id;
    status.baseline_generation = dryc::baseline_generation(root);
    return status;
}

std::string project_memory_json(const ProjectMemoryStatus &status) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"dryc.project-memory.v4\",\n"
        << "  \"root\":\"" << escape_json(status.root.string()) << "\",\n"
        << "  \"token_shards\":" << status.token_shards << ",\n"
        << "  \"token_cache_bytes\":" << status.token_cache_bytes << ",\n"
        << "  \"anchor_shards\":" << status.anchor_shards << ",\n"
        << "  \"anchor_cache_bytes\":" << status.anchor_cache_bytes << ",\n"
        << "  \"retrieval_generation_available\":" << (status.retrieval_generation_available ? "true" : "false") << ",\n"
        << "  \"retrieval_generation_bytes\":" << status.retrieval_generation_bytes << ",\n"
        << "  \"graph_generations\":" << status.graph_generations << ",\n"
        << "  \"project_transactions\":" << status.project_transactions << ",\n"
        << "  \"canonical_generations\":" << status.canonical_generations << ",\n"
        << "  \"intelligence_manifests\":" << status.intelligence_manifests << ",\n"
        << "  \"current_transaction_id\":\"" << escape_json(status.current_transaction_id) << "\",\n"
        << "  \"window_shards\":" << status.window_shards << ",\n"
        << "  \"window_cache_bytes\":" << status.window_cache_bytes << ",\n"
        << "  \"semantic_shards\":" << status.semantic_shards << ",\n"
        << "  \"semantic_cache_bytes\":" << status.semantic_cache_bytes << ",\n"
        << "  \"mission_contracts\":" << status.mission_contracts << ",\n"
        << "  \"project_graph_available\":" << (status.project_graph_available ? "true" : "false") << ",\n"
        << "  \"project_graph_fresh\":" << (status.project_graph_fresh ? "true" : "false") << ",\n"
        << "  \"project_graph_bytes\":" << status.project_graph_bytes << ",\n"
        << "  \"active_mission_id\":\"" << escape_json(status.active_mission_id) << "\",\n"
        << "  \"finding_journals\":" << status.finding_journals << ",\n"
        << "  \"evidence_files\":" << status.evidence_files << ",\n"
        << "  \"run_files\":" << status.run_files << ",\n"
        << "  \"latest_run_id\":\"" << escape_json(status.latest_run_id) << "\",\n"
        << "  \"baseline_run_id\":\"" << escape_json(status.baseline_run_id) << "\",\n"
        << "  \"baseline_generation\":" << status.baseline_generation << "\n}";
    return out.str();
}

void record_finding_observations(const ScanReport &report,
                                 const RunSnapshot &snapshot,
                                 const std::optional<RunSnapshot> &previous) {
    const auto previous_map = previous ? snapshot_identity_map(*previous)
                                       : std::map<std::string, std::string>{};
    std::set<std::string> current_keys;

    for (const auto &finding : report.findings) {
        if (finding.correspondence_key.empty()) continue;
        current_keys.insert(finding.correspondence_key);
        FindingHistoryEntry entry;
        entry.run_id = snapshot.run_id;
        entry.created_utc = snapshot.created_utc;
        entry.fingerprint = finding.fingerprint;
        entry.kind = kind_name(finding.kind);
        entry.confidence = finding.confidence;
        entry.occurrences = finding.locations.size();
        entry.estimated_removable_lines = finding.estimated_removable_lines;

        const auto old = previous_map.find(finding.correspondence_key);
        if (old == previous_map.end()) entry.state = "new";
        else if (old->second == finding.fingerprint) entry.state = "unchanged";
        else entry.state = "updated";
        append_entry(report.root, finding.correspondence_key, entry);
    }

    if (!previous) return;
    for (const auto &[key, fingerprint] : previous_map) {
        if (current_keys.contains(key)) continue;
        FindingHistoryEntry entry;
        entry.run_id = snapshot.run_id;
        entry.created_utc = snapshot.created_utc;
        entry.state = "absent";
        entry.fingerprint = fingerprint;
        append_entry(report.root, key, entry);
    }
}

std::vector<FindingHistoryEntry> load_finding_history(
    const std::filesystem::path &root,
    const std::string &correspondence_key,
    std::size_t limit) {
    std::ifstream input(history_directory(root) / (correspondence_key + ".log"));
    if (!input) return {};

    std::vector<FindingHistoryEntry> entries;
    std::string line;
    while (std::getline(input, line)) {
        const auto fields = split_tabs(line);
        if (fields.size() != 8) continue;
        FindingHistoryEntry entry;
        entry.run_id = fields[0];
        entry.created_utc = fields[1];
        entry.state = fields[2];
        entry.fingerprint = fields[3];
        entry.kind = fields[4];
        try {
            entry.confidence = std::stod(fields[5]);
            entry.occurrences = static_cast<std::size_t>(std::stoull(fields[6]));
            entry.estimated_removable_lines = static_cast<std::size_t>(std::stoull(fields[7]));
        } catch (const std::exception &) {
            continue;
        }
        entries.push_back(std::move(entry));
    }
    if (entries.size() > limit) {
        entries.erase(entries.begin(), entries.end() - static_cast<std::ptrdiff_t>(limit));
    }
    return entries;
}

std::string finding_history_json(const CloneCluster &finding,
                                 const std::vector<FindingHistoryEntry> &history) {
    std::ostringstream out;
    out << "{\n  \"schema\": \"dryc.finding-history.v1\",\n"
        << "  \"finding_id\": " << finding.id << ",\n"
        << "  \"correspondence_key\": \"" << escape_json(finding.correspondence_key) << "\",\n"
        << "  \"events\": [\n";
    for (std::size_t i = 0; i < history.size(); ++i) {
        const auto &entry = history[i];
        out << "    {\"run_id\":\"" << escape_json(entry.run_id)
            << "\",\"created_utc\":\"" << escape_json(entry.created_utc)
            << "\",\"state\":\"" << escape_json(entry.state)
            << "\",\"fingerprint\":\"" << escape_json(entry.fingerprint)
            << "\",\"kind\":\"" << escape_json(entry.kind)
            << "\",\"confidence\":" << std::fixed << std::setprecision(3) << entry.confidence
            << ",\"occurrences\":" << entry.occurrences
            << ",\"estimated_removable_lines\":" << entry.estimated_removable_lines << "}";
        if (i + 1 != history.size()) out << ',';
        out << '\n';
    }
    out << "  ]\n}";
    return out.str();
}

} // namespace dryc
