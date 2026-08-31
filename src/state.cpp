#include "dryc/state.hpp"
#include "dryc/fingerprint.hpp"
#include "dryc/report.hpp"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace dryc {
namespace {

std::filesystem::path project_root(const std::filesystem::path &root) {
    if (std::filesystem::is_regular_file(root)) return root.parent_path();
    return root;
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

std::string now_utc() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t value = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &value);
#else
    gmtime_r(&value, &tm);
#endif
    std::ostringstream out;
    out << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}

std::string run_id_now() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t value = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &value);
#else
    gmtime_r(&value, &tm);
#endif
    const auto micros = std::chrono::duration_cast<std::chrono::microseconds>(
        now.time_since_epoch()).count() % 1000000;
    std::ostringstream out;
    out << std::put_time(&tm, "%Y%m%dT%H%M%S") << '-'
        << std::setw(6) << std::setfill('0') << micros << 'Z';
    return out.str();
}

std::optional<std::size_t> json_field_value_start(const std::string &text,
                                                   const std::string &field) {
    const std::string needle = "\"" + field + "\"";
    std::size_t position = text.find(needle);
    if (position == std::string::npos) return std::nullopt;
    position = text.find(':', position + needle.size());
    if (position == std::string::npos) return std::nullopt;
    ++position;
    while (position < text.size() &&
           std::isspace(static_cast<unsigned char>(text[position])) != 0) {
        ++position;
    }
    return position;
}

std::optional<std::pair<std::string, std::size_t>> parse_json_string_at(
    const std::string &text, std::size_t position) {
    if (position >= text.size() || text[position] != '"') return std::nullopt;
    ++position;
    std::string value;
    while (position < text.size()) {
        const char ch = text[position++];
        if (ch == '"') return std::pair<std::string, std::size_t>{std::move(value), position};
        if (ch != '\\') {
            value.push_back(ch);
            continue;
        }
        if (position >= text.size()) return std::nullopt;
        const char escaped = text[position++];
        switch (escaped) {
            case '"': value.push_back('"'); break;
            case '\\': value.push_back('\\'); break;
            case '/': value.push_back('/'); break;
            case 'b': value.push_back('\b'); break;
            case 'f': value.push_back('\f'); break;
            case 'n': value.push_back('\n'); break;
            case 'r': value.push_back('\r'); break;
            case 't': value.push_back('\t'); break;
            default:
                // dryc's state writer currently emits no \u escapes. Treat an
                // unknown escape conservatively instead of inventing Unicode.
                value.push_back(escaped);
                break;
        }
    }
    return std::nullopt;
}

std::optional<std::string> json_string_field(const std::string &text,
                                             const std::string &field) {
    const auto start = json_field_value_start(text, field);
    if (!start) return std::nullopt;
    const auto parsed = parse_json_string_at(text, *start);
    return parsed ? std::optional<std::string>{parsed->first} : std::nullopt;
}

std::optional<std::size_t> json_size_field(const std::string &text,
                                           const std::string &field) {
    const auto start = json_field_value_start(text, field);
    if (!start || *start >= text.size() ||
        std::isdigit(static_cast<unsigned char>(text[*start])) == 0) {
        return std::nullopt;
    }
    std::size_t end = *start;
    while (end < text.size() &&
           std::isdigit(static_cast<unsigned char>(text[end])) != 0) {
        ++end;
    }
    try {
        return static_cast<std::size_t>(std::stoull(text.substr(*start, end - *start)));
    } catch (const std::exception &) {
        return std::nullopt;
    }
}

std::vector<std::string> json_string_array_field(const std::string &text,
                                                 const std::string &field) {
    const auto start = json_field_value_start(text, field);
    if (!start || *start >= text.size() || text[*start] != '[') return {};

    std::vector<std::string> result;
    std::size_t position = *start + 1;
    while (position < text.size()) {
        while (position < text.size() &&
               std::isspace(static_cast<unsigned char>(text[position])) != 0) {
            ++position;
        }
        if (position >= text.size() || text[position] == ']') break;
        const auto parsed = parse_json_string_at(text, position);
        if (!parsed) return {};
        result.push_back(parsed->first);
        position = parsed->second;
        while (position < text.size() &&
               std::isspace(static_cast<unsigned char>(text[position])) != 0) {
            ++position;
        }
        if (position < text.size() && text[position] == ',') {
            ++position;
            continue;
        }
        if (position < text.size() && text[position] == ']') break;
        return {};
    }
    return result;
}

std::optional<RunSnapshot> parse_snapshot(const std::filesystem::path &path) {
    std::ifstream input(path);
    if (!input) return std::nullopt;
    std::ostringstream buffer;
    buffer << input.rdbuf();
    const std::string text = buffer.str();

    RunSnapshot snapshot;
    const auto schema = json_string_field(text, "schema");
    const auto run_id = json_string_field(text, "run_id");
    const auto created = json_string_field(text, "created_utc");
    const auto root = json_string_field(text, "root");
    const auto backend = json_string_field(text, "backend");
    const auto files = json_size_field(text, "files");
    const auto lines = json_size_field(text, "lines");
    const auto bytes = json_size_field(text, "bytes");
    const auto clusters = json_size_field(text, "clusters");
    if (!schema || !run_id || !created || !root || !backend || !files || !lines ||
        !bytes || !clusters) {
        return std::nullopt;
    }

    // v2+ store physical clone surface separately from estimated savings.
    // v1 had only candidate_duplicate_lines. Keep old histories readable.
    const auto legacy = json_size_field(text, "candidate_duplicate_lines");
    const auto surface = json_size_field(text, "duplicate_surface_lines");
    const auto removable = json_size_field(text, "candidate_removable_lines");
    if (!legacy && (!surface || !removable)) return std::nullopt;

    snapshot.schema = *schema;
    snapshot.run_id = *run_id;
    snapshot.created_utc = *created;
    snapshot.root = *root;
    snapshot.backend = *backend;
    snapshot.source_tree_fingerprint =
        json_string_field(text, "source_tree_fingerprint").value_or("");
    snapshot.analysis_fingerprint =
        json_string_field(text, "analysis_fingerprint").value_or("");
    snapshot.compilation_database_fingerprint =
        json_string_field(text, "compilation_database_fingerprint").value_or("");
    snapshot.toolchain_identity =
        json_string_field(text, "toolchain_identity").value_or("");
    snapshot.files = *files;
    snapshot.lines = *lines;
    snapshot.bytes = *bytes;
    snapshot.clusters = *clusters;
    snapshot.duplicate_surface_lines = surface ? *surface : *legacy;
    snapshot.candidate_removable_lines = removable ? *removable : *legacy;
    snapshot.canonical_components_reused =
        json_size_field(text, "canonical_components_reused").value_or(0);
    snapshot.canonical_components_rebuilt =
        json_size_field(text, "canonical_components_rebuilt").value_or(0);
    snapshot.canonical_contributions_reused =
        json_size_field(text, "canonical_contributions_reused").value_or(0);
    snapshot.canonical_contributions_rebuilt =
        json_size_field(text, "canonical_contributions_rebuilt").value_or(0);
    snapshot.canonical_findings_reused =
        json_size_field(text, "canonical_findings_reused").value_or(0);
    snapshot.canonical_findings_rebuilt =
        json_size_field(text, "canonical_findings_rebuilt").value_or(0);
    snapshot.canonical_support_invalidations =
        json_size_field(text, "canonical_support_invalidations").value_or(0);
    snapshot.canonical_transaction_fingerprint =
        json_string_field(text, "canonical_transaction_fingerprint").value_or("");
    snapshot.candidate_fingerprints =
        json_string_array_field(text, "candidate_fingerprints");
    snapshot.candidate_correspondence_keys =
        json_string_array_field(text, "candidate_correspondence_keys");
    return snapshot;
}

void write_text(const std::filesystem::path &path, const std::string &text) {
    std::filesystem::create_directories(path.parent_path());
    auto temporary = path; temporary += ".tmp";
    {
        std::ofstream output(temporary, std::ios::trunc);
        if (!output) throw std::runtime_error("cannot write dryc state: " + temporary.string());
        output << text << '\n';
    }
    std::error_code ec;
    std::filesystem::rename(temporary, path, ec);
    if (ec) {
        std::filesystem::remove(path, ec);
        ec.clear();
        std::filesystem::rename(temporary, path, ec);
        if (ec) throw std::runtime_error("cannot commit dryc state: " + path.string());
    }
}

long long delta_size(std::size_t current, std::size_t previous) {
    if (current >= previous) return static_cast<long long>(current - previous);
    return -static_cast<long long>(previous - current);
}

std::vector<std::string> split_pipe(std::string_view line) {
    std::vector<std::string> fields;
    std::size_t begin = 0;
    for (;;) {
        const std::size_t end = line.find('|', begin);
        if (end == std::string_view::npos) {
            fields.emplace_back(line.substr(begin));
            break;
        }
        fields.emplace_back(line.substr(begin, end - begin));
        begin = end + 1;
    }
    return fields;
}

std::filesystem::path baseline_ledger_path(const std::filesystem::path &root) {
    return state_directory(root) / "baseline-ledger.log";
}

std::optional<std::vector<std::string>> baseline_ledger_tail(
    const std::filesystem::path &root) {
    std::ifstream input(baseline_ledger_path(root));
    if (!input) return std::nullopt;
    std::string line;
    std::string last;
    while (std::getline(input, line)) {
        if (!line.empty()) last = line;
    }
    if (last.empty()) return std::nullopt;
    auto fields = split_pipe(last);
    if (fields.size() != 5) return std::nullopt;
    return fields;
}

std::string baseline_ledger_hash(std::string_view previous_hash,
                                 const RunSnapshot &snapshot) {
    return stable_fingerprint(std::vector<std::string>{
        "dryc-baseline-ledger-v1",
        std::string(previous_hash),
        snapshot.run_id,
        snapshot.created_utc,
        snapshot.source_tree_fingerprint,
        snapshot.analysis_fingerprint,
    });
}

bool baseline_ledger_matches(const std::filesystem::path &root,
                             const RunSnapshot &baseline) {
    const auto tail = baseline_ledger_tail(root);
    if (!tail) return false;
    const auto &fields = *tail;
    if (fields[0] != baseline.run_id ||
        fields[1] != baseline.source_tree_fingerprint ||
        fields[2] != baseline.analysis_fingerprint) {
        return false;
    }
    return fields[4] == baseline_ledger_hash(fields[3], baseline);
}

} // namespace

const char *baseline_state_name(BaselineState state) {
    switch (state) {
        case BaselineState::new_result: return "new";
        case BaselineState::unchanged: return "unchanged";
        case BaselineState::updated: return "updated";
        case BaselineState::absent: return "absent";
    }
    return "unknown";
}

std::filesystem::path state_directory(const std::filesystem::path &root) {
    return project_root(root) / ".dryc";
}

RunSnapshot snapshot_from_report(const ScanReport &report) {
    RunSnapshot snapshot;
    snapshot.run_id = run_id_now();
    snapshot.created_utc = now_utc();
    snapshot.root = std::filesystem::absolute(project_root(report.root)).lexically_normal();
    snapshot.backend = backend_name(report.semantic.backend);
    snapshot.source_tree_fingerprint = report.source_tree_fingerprint;
    snapshot.analysis_fingerprint = report.analysis_fingerprint;
    snapshot.compilation_database_fingerprint =
        report.semantic.compilation_database_fingerprint;
    snapshot.toolchain_identity = report.semantic.toolchain_identity;
    snapshot.files = report.files.size();
    snapshot.lines = report.total_lines;
    snapshot.bytes = report.total_bytes;
    snapshot.clusters = report.findings.size();
    snapshot.duplicate_surface_lines = report.duplicate_surface_lines;
    snapshot.candidate_removable_lines = report.candidate_removable_lines;
    snapshot.canonical_components_reused = report.canonical_components_reused;
    snapshot.canonical_components_rebuilt = report.canonical_components_rebuilt;
    snapshot.canonical_contributions_reused = report.canonical_contributions_reused;
    snapshot.canonical_contributions_rebuilt = report.canonical_contributions_rebuilt;
    snapshot.canonical_findings_reused = report.canonical_findings_reused;
    snapshot.canonical_findings_rebuilt = report.canonical_findings_rebuilt;
    snapshot.canonical_support_invalidations = report.canonical_support_invalidations;
    snapshot.canonical_transaction_fingerprint = report.canonical_transaction_fingerprint;

    std::vector<std::pair<std::string, std::string>> candidates;
    candidates.reserve(report.findings.size());
    for (const auto &cluster : report.findings) {
        if (!cluster.fingerprint.empty()) {
            candidates.emplace_back(cluster.fingerprint, cluster.correspondence_key);
        }
    }
    std::sort(candidates.begin(), candidates.end());
    candidates.erase(std::unique(candidates.begin(), candidates.end()), candidates.end());
    for (const auto &[fingerprint, correspondence] : candidates) {
        snapshot.candidate_fingerprints.push_back(fingerprint);
        snapshot.candidate_correspondence_keys.push_back(correspondence);
    }
    return snapshot;
}

RunDelta compare_runs(const RunSnapshot &current, const RunSnapshot &previous) {
    RunDelta delta;
    delta.available = true;
    delta.against_run_id = previous.run_id;
    delta.lines = delta_size(current.lines, previous.lines);
    delta.bytes = delta_size(current.bytes, previous.bytes);
    delta.clusters = delta_size(current.clusters, previous.clusters);
    delta.duplicate_surface_lines = delta_size(
        current.duplicate_surface_lines, previous.duplicate_surface_lines);
    delta.candidate_removable_lines = delta_size(
        current.candidate_removable_lines, previous.candidate_removable_lines);
    delta.analysis_compatible = current.analysis_fingerprint.empty() ||
        previous.analysis_fingerprint.empty() ||
        current.analysis_fingerprint == previous.analysis_fingerprint;

    std::vector<bool> before_matched(previous.candidate_fingerprints.size(), false);
    std::vector<bool> after_matched(current.candidate_fingerprints.size(), false);

    for (std::size_t after = 0; after < current.candidate_fingerprints.size(); ++after) {
        for (std::size_t before = 0; before < previous.candidate_fingerprints.size(); ++before) {
            if (before_matched[before]) continue;
            if (current.candidate_fingerprints[after] == previous.candidate_fingerprints[before]) {
                after_matched[after] = true;
                before_matched[before] = true;
                ++delta.unchanged_candidates;
                break;
            }
        }
    }

    // "updated" is conservative. A correspondence key must be unique among
    // the still-unmatched findings on both sides. Ambiguity becomes new/absent.
    std::map<std::string, std::vector<std::size_t>> before_by_key;
    std::map<std::string, std::vector<std::size_t>> after_by_key;
    for (std::size_t i = 0;
         i < previous.candidate_correspondence_keys.size() && i < before_matched.size();
         ++i) {
        if (!before_matched[i] && !previous.candidate_correspondence_keys[i].empty()) {
            before_by_key[previous.candidate_correspondence_keys[i]].push_back(i);
        }
    }
    for (std::size_t i = 0;
         i < current.candidate_correspondence_keys.size() && i < after_matched.size();
         ++i) {
        if (!after_matched[i] && !current.candidate_correspondence_keys[i].empty()) {
            after_by_key[current.candidate_correspondence_keys[i]].push_back(i);
        }
    }
    for (const auto &[key, after_indices] : after_by_key) {
        const auto before_it = before_by_key.find(key);
        if (after_indices.size() != 1 || before_it == before_by_key.end() ||
            before_it->second.size() != 1) {
            continue;
        }
        const std::size_t after = after_indices.front();
        const std::size_t before = before_it->second.front();
        if (after_matched[after] || before_matched[before]) continue;
        after_matched[after] = true;
        before_matched[before] = true;
        ++delta.updated_candidates;
    }

    for (const bool matched : after_matched) {
        if (!matched) ++delta.new_candidates;
    }
    for (const bool matched : before_matched) {
        if (!matched) ++delta.absent_candidates;
    }
    return delta;
}

std::optional<RunSnapshot> load_latest_run(const std::filesystem::path &root) {
    return parse_snapshot(state_directory(root) / "latest.json");
}

std::optional<RunSnapshot> load_baseline(const std::filesystem::path &root) {
    return parse_snapshot(state_directory(root) / "baseline.json");
}

RunHistory load_history(const std::filesystem::path &root, std::size_t limit) {
    RunHistory history;
    const auto directory = state_directory(root) / "runs";
    if (!std::filesystem::exists(directory)) return history;

    std::vector<std::filesystem::path> paths;
    for (const auto &entry : std::filesystem::directory_iterator(directory)) {
        if (entry.is_regular_file() && entry.path().extension() == ".json") {
            paths.push_back(entry.path());
        }
    }
    std::sort(paths.begin(), paths.end());
    if (paths.size() > limit) {
        paths.erase(paths.begin(),
                    paths.end() - static_cast<std::ptrdiff_t>(limit));
    }
    for (const auto &path : paths) {
        if (auto snapshot = parse_snapshot(path)) history.runs.push_back(std::move(*snapshot));
    }
    return history;
}

void record_run(const RunSnapshot &snapshot) {
    const auto directory = state_directory(snapshot.root);
    write_text(directory / "runs" / (snapshot.run_id + ".json"), snapshot_json(snapshot));
    write_text(directory / "latest.json", snapshot_json(snapshot));
}

void save_baseline(const RunSnapshot &snapshot) {
    const auto directory = state_directory(snapshot.root);
    std::string previous_hash;
    if (const auto tail = baseline_ledger_tail(snapshot.root)) previous_hash = (*tail)[4];

    // Baseline first, ledger second. If the process is interrupted between the
    // two writes, future guards intentionally detect the mismatch instead of
    // silently trusting a half-committed acceptance event.
    write_text(directory / "baseline.json", snapshot_json(snapshot));
    std::filesystem::create_directories(directory);
    std::ofstream ledger(directory / "baseline-ledger.log", std::ios::app);
    if (!ledger) throw std::runtime_error("cannot append dryc baseline ledger");
    ledger << snapshot.run_id << '|'
           << snapshot.source_tree_fingerprint << '|'
           << snapshot.analysis_fingerprint << '|'
           << previous_hash << '|'
           << baseline_ledger_hash(previous_hash, snapshot) << '\n';
}

std::size_t baseline_generation(const std::filesystem::path &root) {
    std::ifstream input(baseline_ledger_path(root));
    if (!input) return 0;
    std::size_t count = 0;
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty()) ++count;
    }
    return count;
}

GuardResult evaluate_guard(const RunSnapshot &current,
                           const std::filesystem::path &root,
                           const GuardPolicy &policy) {
    GuardResult result;
    result.current = current;
    auto reference = load_baseline(root);
    result.used_baseline = reference.has_value();
    if (!reference) reference = load_latest_run(root);
    if (!reference) return result;

    result.has_reference = true;
    result.reference = *reference;
    result.delta = compare_runs(current, *reference);

    if (result.used_baseline) {
        // Legacy baselines predate the ledger and remain readable, but current
        // baselines are expected to have append-only acceptance provenance.
        if (reference->schema == "dryc.run.v3" || reference->schema == "dryc.run.v4" ||
            reference->schema == "dryc.run.v5") {
            result.baseline_integrity_ok = baseline_ledger_matches(root, *reference);
            if (!result.baseline_integrity_ok) {
                result.violations.push_back(
                    "accepted baseline does not match its append-only ledger");
            }
        }
    }
    if (!result.delta.analysis_compatible) {
        result.violations.push_back(
            "analysis identity changed; baseline refresh requires explicit acceptance");
    }

    const long long allowed_lines = policy.strict ? 0 : policy.max_line_growth;
    const long long allowed_duplicate = policy.strict ? 0 : policy.max_duplicate_growth;
    if (result.delta.lines > allowed_lines) {
        result.violations.push_back(
            "source grew by " + std::to_string(result.delta.lines) + " LOC");
    }
    if (result.delta.duplicate_surface_lines > allowed_duplicate) {
        result.violations.push_back(
            "clone surface grew by " +
            std::to_string(result.delta.duplicate_surface_lines) + " LOC");
    }
    result.passed = result.violations.empty();
    return result;
}

std::string snapshot_json(const RunSnapshot &snapshot) {
    std::ostringstream out;
    out << "{\n"
        << "  \"schema\": \"" << escape_json(snapshot.schema) << "\",\n"
        << "  \"run_id\": \"" << escape_json(snapshot.run_id) << "\",\n"
        << "  \"created_utc\": \"" << escape_json(snapshot.created_utc) << "\",\n"
        << "  \"root\": \"" << escape_json(snapshot.root.string()) << "\",\n"
        << "  \"backend\": \"" << escape_json(snapshot.backend) << "\",\n"
        << "  \"source_tree_fingerprint\": \""
        << escape_json(snapshot.source_tree_fingerprint) << "\",\n"
        << "  \"analysis_fingerprint\": \""
        << escape_json(snapshot.analysis_fingerprint) << "\",\n"
        << "  \"compilation_database_fingerprint\": \""
        << escape_json(snapshot.compilation_database_fingerprint) << "\",\n"
        << "  \"toolchain_identity\": \""
        << escape_json(snapshot.toolchain_identity) << "\",\n"
        << "  \"files\": " << snapshot.files << ",\n"
        << "  \"lines\": " << snapshot.lines << ",\n"
        << "  \"bytes\": " << snapshot.bytes << ",\n"
        << "  \"clusters\": " << snapshot.clusters << ",\n"
        << "  \"duplicate_surface_lines\": " << snapshot.duplicate_surface_lines << ",\n"
        << "  \"candidate_removable_lines\": " << snapshot.candidate_removable_lines << ",\n"
        << "  \"canonical_components_reused\": " << snapshot.canonical_components_reused << ",\n"
        << "  \"canonical_components_rebuilt\": " << snapshot.canonical_components_rebuilt << ",\n"
        << "  \"canonical_contributions_reused\": " << snapshot.canonical_contributions_reused << ",\n"
        << "  \"canonical_contributions_rebuilt\": " << snapshot.canonical_contributions_rebuilt << ",\n"
        << "  \"canonical_findings_reused\": " << snapshot.canonical_findings_reused << ",\n"
        << "  \"canonical_findings_rebuilt\": " << snapshot.canonical_findings_rebuilt << ",\n"
        << "  \"canonical_support_invalidations\": " << snapshot.canonical_support_invalidations << ",\n"
        << "  \"canonical_transaction_fingerprint\": \""
        << escape_json(snapshot.canonical_transaction_fingerprint) << "\",\n"
        << "  \"candidate_fingerprints\": [";
    for (std::size_t i = 0; i < snapshot.candidate_fingerprints.size(); ++i) {
        if (i) out << ", ";
        out << '"' << escape_json(snapshot.candidate_fingerprints[i]) << '"';
    }
    out << "],\n  \"candidate_correspondence_keys\": [";
    for (std::size_t i = 0; i < snapshot.candidate_correspondence_keys.size(); ++i) {
        if (i) out << ", ";
        out << '"' << escape_json(snapshot.candidate_correspondence_keys[i]) << '"';
    }
    out << "]\n}";
    return out.str();
}

std::string delta_json(const RunDelta &delta) {
    std::ostringstream out;
    out << "{\"available\":" << (delta.available ? "true" : "false")
        << ",\"against_run_id\":\"" << escape_json(delta.against_run_id) << "\""
        << ",\"lines\":" << delta.lines
        << ",\"bytes\":" << delta.bytes
        << ",\"clusters\":" << delta.clusters
        << ",\"duplicate_surface_lines\":" << delta.duplicate_surface_lines
        << ",\"candidate_removable_lines\":" << delta.candidate_removable_lines
        << ",\"new_candidates\":" << delta.new_candidates
        << ",\"unchanged_candidates\":" << delta.unchanged_candidates
        << ",\"updated_candidates\":" << delta.updated_candidates
        << ",\"absent_candidates\":" << delta.absent_candidates
        << ",\"analysis_compatible\":"
        << (delta.analysis_compatible ? "true" : "false") << '}';
    return out.str();
}

std::string guard_json(const GuardResult &result) {
    std::ostringstream out;
    out << "{\n"
        << "  \"schema\": \"dryc.guard.v3\",\n"
        << "  \"status\": \"" << (result.passed ? "pass" : "fail") << "\",\n"
        << "  \"has_reference\": " << (result.has_reference ? "true" : "false") << ",\n"
        << "  \"baseline_integrity_ok\": "
        << (result.baseline_integrity_ok ? "true" : "false") << ",\n"
        << "  \"reference_kind\": \""
        << (result.used_baseline ? "baseline" : "last-run") << "\",\n"
        << "  \"delta\": " << delta_json(result.delta) << ",\n"
        << "  \"violations\": [";
    for (std::size_t i = 0; i < result.violations.size(); ++i) {
        if (i) out << ", ";
        out << '"' << escape_json(result.violations[i]) << '"';
    }
    out << "]\n}";
    return out.str();
}

} // namespace dryc
