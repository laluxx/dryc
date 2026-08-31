#include "dryc/mission.hpp"

#include "dryc/fingerprint.hpp"
#include "dryc/report.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <system_error>

namespace dryc {
namespace {

std::string now_utc_id() {
    const auto now = std::chrono::system_clock::now();
    const auto seconds = std::chrono::time_point_cast<std::chrono::seconds>(now);
    const std::time_t tt = std::chrono::system_clock::to_time_t(seconds);
    std::tm tm{};
    gmtime_r(&tt, &tm);
    const auto micros = std::chrono::duration_cast<std::chrono::microseconds>(
        now.time_since_epoch()).count() % 1'000'000;
    std::ostringstream out;
    out << std::put_time(&tm, "%Y%m%dT%H%M%S") << '-'
        << std::setw(6) << std::setfill('0') << micros << 'Z';
    return out.str();
}

std::string now_utc_text() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    gmtime_r(&tt, &tm);
    std::ostringstream out;
    out << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}

std::filesystem::path normalized_root(const std::filesystem::path &root) {
    std::error_code ec;
    auto path = std::filesystem::weakly_canonical(root, ec);
    if (ec) path = std::filesystem::absolute(root, ec);
    if (std::filesystem::is_regular_file(path, ec)) return path.parent_path();
    return path.lexically_normal();
}

std::filesystem::path normalized_path(const std::filesystem::path &path) {
    std::error_code ec;
    auto result = std::filesystem::weakly_canonical(path, ec);
    if (ec) result = std::filesystem::absolute(path, ec);
    return result.lexically_normal();
}

std::filesystem::path relative_to_root(const std::filesystem::path &root,
                                       const std::filesystem::path &path) {
    const auto base = normalized_root(root);
    const auto absolute = normalized_path(path.is_absolute() ? path : base / path);
    std::error_code ec;
    const auto relative = std::filesystem::relative(absolute, base, ec);
    return ec ? absolute : relative.lexically_normal();
}

bool ignored_directory_name(std::string_view name) {
    if (name == ".git" || name == ".dryc" || name == ".cache" ||
        name == "node_modules" || name == "dist" || name == "out" ||
        name == "target") return true;
    return name == "build" || name.rfind("build-", 0) == 0 ||
           name.rfind("cmake-build-", 0) == 0;
}

std::vector<MissionFileState> snapshot_project_files(const std::filesystem::path &root) {
    const auto base = normalized_root(root);
    std::vector<MissionFileState> files;
    if (!std::filesystem::exists(base)) return files;

    std::filesystem::recursive_directory_iterator it(
        base, std::filesystem::directory_options::skip_permission_denied);
    const std::filesystem::recursive_directory_iterator end;
    for (; it != end; ++it) {
        const auto &entry = *it;
        if (entry.is_directory()) {
            if (ignored_directory_name(entry.path().filename().string())) {
                it.disable_recursion_pending();
            }
            continue;
        }
        if (!entry.is_regular_file()) continue;
        std::error_code ec;
        const auto size = entry.file_size(ec);
        if (ec || size > 8U * 1024U * 1024U) continue;
        const auto relative = relative_to_root(base, entry.path());
        files.push_back({relative, file_fingerprint(entry.path())});
    }
    std::sort(files.begin(), files.end(), [](const auto &a, const auto &b) {
        return a.path.string() < b.path.string();
    });
    return files;
}

std::vector<MissionFileState> protected_files(const std::filesystem::path &root) {
    const auto base = normalized_root(root);
    const std::vector<std::filesystem::path> candidates{
        ".dryc/config", ".dryc/settings", ".dryc/baseline.json", ".dryc/baseline-ledger.log"};
    std::vector<MissionFileState> result;
    for (const auto &relative : candidates) {
        const auto absolute = base / relative;
        if (std::filesystem::is_regular_file(absolute)) {
            result.push_back({relative, file_fingerprint(absolute)});
        }
    }
    return result;
}

bool strong_finding(const CloneCluster &finding) {
    const auto strong = [](CloneKind kind) {
        return kind == CloneKind::exact || kind == CloneKind::lexical_normalized ||
               kind == CloneKind::ast_structural || kind == CloneKind::clang_type2;
    };
    if (strong(finding.kind)) return true;
    return std::any_of(finding.evidence_kinds.begin(), finding.evidence_kinds.end(), strong);
}

std::vector<std::string> verified_keys(const ScanReport &report) {
    std::vector<std::string> keys;
    for (const auto &finding : report.findings) {
        if (strong_finding(finding)) keys.push_back(finding.correspondence_key);
    }
    std::sort(keys.begin(), keys.end());
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
    return keys;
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

std::filesystem::path missions_directory(const std::filesystem::path &root) {
    return state_directory(normalized_root(root)) / "missions-v1";
}

std::filesystem::path active_mission_path(const std::filesystem::path &root) {
    return state_directory(normalized_root(root)) / "active-mission";
}

void append_event(const MissionContract &mission, std::string_view state,
                  std::string_view detail) {
    const auto directory = missions_directory(mission.root);
    std::filesystem::create_directories(directory);
    std::ofstream out(directory / (mission.mission_id + ".log"), std::ios::app);
    if (!out) throw std::runtime_error("cannot append dryc mission journal");
    out << now_utc_text() << '\t' << state << '\t' << detail << '\n';
}

void write_contract(const MissionContract &mission) {
    const auto directory = missions_directory(mission.root);
    std::filesystem::create_directories(directory);
    std::ofstream out(directory / (mission.mission_id + ".state"));
    if (!out) throw std::runtime_error("cannot write dryc mission contract");
    out << "DRYC_MISSION_V2\n";
    out << "mission " << std::quoted(mission.mission_id) << '\n';
    out << "created " << std::quoted(mission.created_utc) << '\n';
    out << "root " << std::quoted(normalized_root(mission.root).string()) << '\n';
    out << "target " << mission.target_id << ' ' << std::quoted(mission.target_fingerprint)
        << ' ' << std::quoted(mission.target_correspondence_key) << ' '
        << std::quoted(mission.target_kind) << ' ' << std::quoted(mission.target_concept)
        << ' ' << mission.target_occurrences << ' ' << mission.target_removable_lines << '\n';
    out << "start " << std::quoted(mission.start.run_id) << ' '
        << std::quoted(mission.start.source_tree_fingerprint) << ' '
        << std::quoted(mission.start.analysis_fingerprint) << ' '
        << mission.start.lines << ' ' << mission.start.bytes << ' '
        << mission.start.clusters << ' ' << mission.start.duplicate_surface_lines << ' '
        << mission.start.candidate_removable_lines << '\n';
    out << "baseline " << std::quoted(mission.baseline_run_id) << ' '
        << mission.baseline_generation << '\n';
    for (const auto &path : mission.allowed_files) {
        out << "allow " << std::quoted(path.string()) << '\n';
    }
    for (const auto &path : mission.suggested_files) {
        out << "suggest " << std::quoted(path.string()) << '\n';
    }
    for (const auto &file : mission.project_manifest) {
        out << "file " << std::quoted(file.path.string()) << ' '
            << std::quoted(file.fingerprint) << '\n';
    }
    for (const auto &file : mission.protected_files) {
        out << "protect " << std::quoted(file.path.string()) << ' '
            << std::quoted(file.fingerprint) << '\n';
    }
    for (const auto &key : mission.verified_finding_keys) {
        out << "verified " << std::quoted(key) << '\n';
    }
    for (const auto &role : mission.target_semantic_roles) {
        out << "role " << std::quoted(role) << '\n';
    }
    for (const auto &location : mission.target_locations) {
        out << "location " << std::quoted(relative_to_root(mission.root, location.path).string())
            << ' ' << location.line_begin << ' ' << location.line_end << '\n';
    }
}

std::optional<MissionContract> read_contract(const std::filesystem::path &root,
                                             const std::string &mission_id) {
    std::ifstream in(missions_directory(root) / (mission_id + ".state"));
    if (!in) return std::nullopt;
    std::string magic;
    std::getline(in, magic);
    if (magic != "DRYC_MISSION_V1" && magic != "DRYC_MISSION_V2") return std::nullopt;

    MissionContract mission;
    mission.root = normalized_root(root);
    std::string record;
    while (in >> record) {
        if (record == "mission") in >> std::quoted(mission.mission_id);
        else if (record == "created") in >> std::quoted(mission.created_utc);
        else if (record == "root") {
            std::string value; in >> std::quoted(value); mission.root = value;
        } else if (record == "target") {
            in >> mission.target_id >> std::quoted(mission.target_fingerprint)
               >> std::quoted(mission.target_correspondence_key)
               >> std::quoted(mission.target_kind) >> std::quoted(mission.target_concept)
               >> mission.target_occurrences >> mission.target_removable_lines;
        } else if (record == "start") {
            in >> std::quoted(mission.start.run_id)
               >> std::quoted(mission.start.source_tree_fingerprint)
               >> std::quoted(mission.start.analysis_fingerprint)
               >> mission.start.lines >> mission.start.bytes >> mission.start.clusters
               >> mission.start.duplicate_surface_lines >> mission.start.candidate_removable_lines;
            mission.start.root = mission.root;
        } else if (record == "baseline") {
            in >> std::quoted(mission.baseline_run_id) >> mission.baseline_generation;
        } else if (record == "allow") {
            std::string value; in >> std::quoted(value); mission.allowed_files.emplace_back(value);
        } else if (record == "suggest") {
            std::string value; in >> std::quoted(value); mission.suggested_files.emplace_back(value);
        } else if (record == "file") {
            MissionFileState value; std::string path;
            in >> std::quoted(path) >> std::quoted(value.fingerprint);
            value.path = path; mission.project_manifest.push_back(std::move(value));
        } else if (record == "protect") {
            MissionFileState value; std::string path;
            in >> std::quoted(path) >> std::quoted(value.fingerprint);
            value.path = path; mission.protected_files.push_back(std::move(value));
        } else if (record == "verified") {
            std::string value; in >> std::quoted(value); mission.verified_finding_keys.push_back(value);
        } else if (record == "role") {
            std::string value; in >> std::quoted(value); mission.target_semantic_roles.push_back(value);
        } else if (record == "location") {
            CloneLocation value; std::string path;
            in >> std::quoted(path) >> value.line_begin >> value.line_end;
            value.path = path; mission.target_locations.push_back(std::move(value));
        }
        std::string rest;
        std::getline(in, rest);
    }
    if (mission.mission_id.empty()) return std::nullopt;
    return mission;
}

std::map<std::string, std::string> manifest_map(const std::vector<MissionFileState> &files) {
    std::map<std::string, std::string> result;
    for (const auto &file : files) result[file.path.lexically_normal().string()] = file.fingerprint;
    return result;
}

std::string manifest_identity(const std::vector<MissionFileState> &files) {
    std::vector<std::string> parts{"dryc-mission-manifest-v1"};
    for (const auto &file : files) {
        parts.push_back(file.path.lexically_normal().string() + "=" + file.fingerprint);
    }
    std::sort(parts.begin() + 1, parts.end());
    return stable_fingerprint(parts);
}

std::filesystem::path green_marker_path(const MissionContract &mission) {
    return missions_directory(mission.root) / (mission.mission_id + ".green");
}

const CloneCluster *current_target(const MissionContract &mission,
                                   const ScanReport &report) {
    for (const auto &finding : report.findings) {
        if (finding.correspondence_key == mission.target_correspondence_key) return &finding;
    }
    if (!mission.target_semantic_roles.empty()) {
        for (const auto &finding : report.findings) {
            for (const auto &role : mission.target_semantic_roles) {
                if (std::find(finding.semantic_roles.begin(), finding.semantic_roles.end(), role) !=
                    finding.semantic_roles.end()) return &finding;
            }
        }
    }
    return nullptr;
}

std::string file_array_json(const std::vector<std::filesystem::path> &files) {
    std::ostringstream out;
    out << '[';
    for (std::size_t i = 0; i < files.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(files[i].string()) << '"';
    }
    out << ']';
    return out.str();
}

} // namespace

const char *mission_target_state_name(MissionTargetState state) {
    switch (state) {
        case MissionTargetState::absent: return "absent";
        case MissionTargetState::reduced: return "reduced";
        case MissionTargetState::unchanged: return "unchanged";
        case MissionTargetState::grew: return "grew";
    }
    return "unknown";
}

MissionContract create_mission(const ScanReport &report, const CloneCluster &target) {
    const auto baseline = load_baseline(report.root);
    if (!baseline) {
        throw std::runtime_error("mission start requires an accepted baseline");
    }
    const auto generation = baseline_generation(report.root);
    if (generation == 0) {
        throw std::runtime_error("mission start requires baseline ledger authority");
    }
    if (load_active_mission(report.root)) {
        throw std::runtime_error("an active mission already exists; gate, accept, or abort it first");
    }

    MissionContract mission;
    mission.mission_id = now_utc_id();
    mission.created_utc = now_utc_text();
    mission.root = normalized_root(report.root);
    mission.target_id = target.id;
    mission.target_fingerprint = target.fingerprint;
    mission.target_correspondence_key = target.correspondence_key;
    mission.target_kind = kind_name(target.kind);
    mission.target_concept = target.concept_label;
    mission.target_occurrences = target.locations.size();
    mission.target_removable_lines = target.estimated_removable_lines;
    mission.target_locations = target.locations;
    mission.target_semantic_roles = target.semantic_roles;
    mission.start = snapshot_from_report(report);
    mission.baseline_run_id = baseline->run_id;
    mission.baseline_generation = generation;
    mission.verified_finding_keys = verified_keys(report);
    mission.project_manifest = snapshot_project_files(report.root);
    mission.protected_files = protected_files(report.root);

    std::set<std::string> allowed;
    for (const auto &location : target.locations) {
        allowed.insert(relative_to_root(report.root, location.path).string());
    }
    for (const auto &path : allowed) mission.allowed_files.emplace_back(path);

    // Impact hints are intentionally advisory. They never widen authority. A supervisor
    // can inspect these paths and start a different mission if the refactor truly needs them.
    std::set<std::string> suggested;
    const auto add_suggested = [&](const std::filesystem::path &path) {
        const auto relative = relative_to_root(report.root, path).string();
        if (!relative.empty() && !allowed.contains(relative)) suggested.insert(relative);
    };
    for (const auto &location : target.locations) {
        const auto target_path = normalized_path(location.path);
        for (const auto &edge : report.semantic.dependency_edges) {
            if (normalized_path(edge.dependency) == target_path) add_suggested(edge.translation_unit);
        }
    }
    std::set<std::string> target_roles(target.semantic_roles.begin(), target.semantic_roles.end());
    for (const auto &edge : report.semantic.call_edges) {
        std::string related_symbol;
        if (target_roles.contains(edge.callee_symbol)) related_symbol = edge.caller_symbol;
        else if (target_roles.contains(edge.caller_symbol)) related_symbol = edge.callee_symbol;
        if (related_symbol.empty()) continue;
        for (const auto &function : report.semantic.functions) {
            if (function.symbol_id == related_symbol) add_suggested(function.location.path);
        }
    }
    constexpr std::size_t suggestion_cap = 16;
    for (const auto &path : suggested) {
        if (mission.suggested_files.size() >= suggestion_cap) break;
        mission.suggested_files.emplace_back(path);
    }
    return mission;
}

void save_mission(const MissionContract &mission) {
    write_contract(mission);
    const auto active = active_mission_path(mission.root);
    std::filesystem::create_directories(active.parent_path());
    std::ofstream out(active);
    if (!out) throw std::runtime_error("cannot write active dryc mission pointer");
    out << mission.mission_id << '\n';
    append_event(mission, "started", mission.target_correspondence_key);
}

std::optional<MissionContract> load_active_mission(const std::filesystem::path &root) {
    std::ifstream in(active_mission_path(root));
    std::string mission_id;
    if (!in || !std::getline(in, mission_id) || mission_id.empty()) return std::nullopt;
    return read_contract(root, mission_id);
}

MissionCheck check_mission(const MissionContract &mission, const ScanReport &report) {
    MissionCheck check;
    check.has_mission = true;
    check.current = snapshot_from_report(report);
    check.delta = compare_runs(check.current, mission.start);
    check.analysis_compatible = mission.start.analysis_fingerprint == check.current.analysis_fingerprint;
    check.source_non_growing = check.delta.lines <= 0;
    check.clone_pressure_non_growing = check.delta.duplicate_surface_lines <= 0;

    const auto current_baseline = load_baseline(mission.root);
    check.baseline_unchanged = current_baseline &&
        current_baseline->run_id == mission.baseline_run_id &&
        baseline_generation(mission.root) == mission.baseline_generation;

    const auto before = manifest_map(mission.project_manifest);
    const auto current_files = snapshot_project_files(mission.root);
    const auto after = manifest_map(current_files);
    std::set<std::string> changed;
    for (const auto &[path, fingerprint] : before) {
        const auto it = after.find(path);
        if (it == after.end() || it->second != fingerprint) changed.insert(path);
    }
    for (const auto &[path, fingerprint] : after) {
        (void)fingerprint;
        if (!before.contains(path)) changed.insert(path);
    }

    std::set<std::string> allowed;
    for (const auto &path : mission.allowed_files) allowed.insert(path.lexically_normal().string());
    for (const auto &path : changed) {
        check.changed_files.emplace_back(path);
        if (!allowed.contains(path)) check.out_of_scope_files.emplace_back(path);
    }
    check.scope_ok = check.out_of_scope_files.empty();

    const auto protected_now = manifest_map(protected_files(mission.root));
    for (const auto &protected_file : mission.protected_files) {
        const std::string path = protected_file.path.lexically_normal().string();
        const auto it = protected_now.find(path);
        if (it == protected_now.end() || it->second != protected_file.fingerprint) {
            check.protected_changed_files.emplace_back(path);
        }
    }
    check.protected_state_ok = check.protected_changed_files.empty();

    const auto current_verified = verified_keys(report);
    std::set<std::string> starting(mission.verified_finding_keys.begin(),
                                   mission.verified_finding_keys.end());
    for (const auto &key : current_verified) {
        if (!starting.contains(key) && key != mission.target_correspondence_key) {
            check.new_verified_findings.push_back(key);
        }
    }
    check.no_new_verified_findings = check.new_verified_findings.empty();

    if (const auto *target = current_target(mission, report)) {
        check.target_current_removable_lines = target->estimated_removable_lines;
        if (target->estimated_removable_lines < mission.target_removable_lines ||
            target->locations.size() < mission.target_occurrences) {
            check.target_state = MissionTargetState::reduced;
            check.target_improved = true;
        } else if (target->estimated_removable_lines > mission.target_removable_lines ||
                   target->locations.size() > mission.target_occurrences) {
            check.target_state = MissionTargetState::grew;
        } else {
            check.target_state = MissionTargetState::unchanged;
        }
    } else {
        check.target_state = MissionTargetState::absent;
        check.target_improved = true;
    }

    if (!check.analysis_compatible) check.violations.push_back("analysis identity changed during mission");
    if (!check.baseline_unchanged) check.violations.push_back("accepted baseline authority changed during mission");
    if (!check.scope_ok) check.violations.push_back("files outside the mission scope were modified");
    if (!check.protected_state_ok) check.violations.push_back("protected dryc verification/baseline state changed");
    if (!check.no_new_verified_findings) check.violations.push_back("new verified duplication appeared");
    if (!check.source_non_growing) check.violations.push_back("source LOC grew during a compression mission");
    if (!check.clone_pressure_non_growing) check.violations.push_back("verified clone pressure grew");
    if (!check.target_improved) check.violations.push_back("target finding was not reduced or removed");

    if (!check.scope_ok) check.next_action = "Revert every out-of-scope change before continuing.";
    else if (!check.protected_state_ok || !check.baseline_unchanged)
        check.next_action = "Restore dryc authority/configuration state; agents may not move the goalposts.";
    else if (!check.no_new_verified_findings || !check.clone_pressure_non_growing)
        check.next_action = "Remove the new verified duplication before asking for acceptance.";
    else if (!check.source_non_growing)
        check.next_action = "Reduce net source growth or justify a different mission with the supervisor.";
    else if (!check.target_improved)
        check.next_action = "Continue on the target inside the allowed files; it has not improved yet.";
    else check.next_action = "Run project verification and mission gate; stop when it is green.";

    return check;
}

MissionGateResult gate_mission(const MissionContract &mission,
                               const ScanReport &report,
                               const VerificationConfig &config) {
    MissionGateResult result;
    result.mission = mission;
    result.check = check_mission(mission, report);
    if (!config.commands.empty()) result.verification = run_verification(mission.root, config);
    result.passed = result.check.passed() && !config.commands.empty() && result.verification.passed;
    if (result.passed) {
        result.check.next_action =
            "Stop. The mission is green; hand control to the supervisor for acceptance.";
    }
    result.evidence_id = now_utc_id();
    append_event(mission, result.passed ? "gate-pass" : "gate-hold",
                 result.check.next_action);
    const auto marker = green_marker_path(mission);
    if (result.passed) {
        std::ofstream green(marker, std::ios::trunc);
        if (!green) throw std::runtime_error("cannot write dryc mission green marker");
        green << result.evidence_id << '\n'
              << manifest_identity(snapshot_project_files(mission.root)) << '\n';
    } else {
        std::error_code ec;
        std::filesystem::remove(marker, ec);
    }
    return result;
}

void save_mission_gate_evidence(const MissionGateResult &result) {
    const auto directory = state_directory(result.mission.root) / "evidence";
    std::filesystem::create_directories(directory);
    std::ofstream out(directory / (result.evidence_id + ".mission.json"));
    if (!out) throw std::runtime_error("cannot write dryc mission evidence");
    out << mission_gate_json(result) << '\n';
}

void accept_mission(const MissionContract &mission) {
    std::ifstream green(green_marker_path(mission));
    std::string evidence_id;
    std::string accepted_manifest;
    if (!green || !std::getline(green, evidence_id) || !std::getline(green, accepted_manifest) ||
        evidence_id.empty() || accepted_manifest.empty()) {
        throw std::runtime_error("mission acceptance requires a current green mission gate");
    }
    if (accepted_manifest != manifest_identity(snapshot_project_files(mission.root))) {
        throw std::runtime_error("project changed after the green mission gate; run mission gate again");
    }
    const auto baseline = load_baseline(mission.root);
    if (!baseline || baseline->run_id != mission.baseline_run_id ||
        baseline_generation(mission.root) != mission.baseline_generation) {
        throw std::runtime_error("baseline authority changed after the mission gate");
    }
    const auto protected_now = manifest_map(protected_files(mission.root));
    for (const auto &file : mission.protected_files) {
        const auto it = protected_now.find(file.path.lexically_normal().string());
        if (it == protected_now.end() || it->second != file.fingerprint) {
            throw std::runtime_error("protected dryc state changed after the mission gate");
        }
    }
    append_event(mission, "accepted", "supervisor accepted green mission " + evidence_id);
    std::error_code ec;
    std::filesystem::remove(active_mission_path(mission.root), ec);
    std::filesystem::remove(green_marker_path(mission), ec);
}

void abort_mission(const MissionContract &mission, std::string_view reason) {
    append_event(mission, "aborted", reason.empty() ? "mission aborted" : reason);
    std::error_code ec;
    std::filesystem::remove(active_mission_path(mission.root), ec);
    std::filesystem::remove(green_marker_path(mission), ec);
}

std::string mission_json(const MissionContract &mission) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"" << mission.schema << "\",\n"
        << "  \"mission_id\":\"" << escape_json(mission.mission_id) << "\",\n"
        << "  \"created_utc\":\"" << escape_json(mission.created_utc) << "\",\n"
        << "  \"root\":\"" << escape_json(mission.root.string()) << "\",\n"
        << "  \"target\":{\"id\":" << mission.target_id
        << ",\"fingerprint\":\"" << escape_json(mission.target_fingerprint)
        << "\",\"correspondence_key\":\"" << escape_json(mission.target_correspondence_key)
        << "\",\"kind\":\"" << escape_json(mission.target_kind)
        << "\",\"concept\":\"" << escape_json(mission.target_concept)
        << "\",\"occurrences\":" << mission.target_occurrences
        << ",\"removable_lines\":" << mission.target_removable_lines << "},\n"
        << "  \"baseline\":{\"run_id\":\"" << escape_json(mission.baseline_run_id)
        << "\",\"generation\":" << mission.baseline_generation << "},\n"
        << "  \"starting\":{\"run_id\":\"" << escape_json(mission.start.run_id)
        << "\",\"lines\":" << mission.start.lines
        << ",\"duplicate_surface_lines\":" << mission.start.duplicate_surface_lines
        << ",\"candidate_removable_lines\":" << mission.start.candidate_removable_lines << "},\n"
        << "  \"allowed_files\":" << file_array_json(mission.allowed_files) << ",\n"
        << "  \"suggested_files\":" << file_array_json(mission.suggested_files) << ",\n"
        << "  \"manifest_files\":" << mission.project_manifest.size() << ",\n"
        << "  \"verified_findings\":" << mission.verified_finding_keys.size() << "\n}";
    return out.str();
}

std::string mission_check_json(const MissionContract &mission, const MissionCheck &check) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"dryc.mission-check.v1\",\n"
        << "  \"mission_id\":\"" << escape_json(mission.mission_id) << "\",\n"
        << "  \"passed\":" << (check.passed() ? "true" : "false") << ",\n"
        << "  \"target_state\":\"" << mission_target_state_name(check.target_state) << "\",\n"
        << "  \"target_current_removable_lines\":" << check.target_current_removable_lines << ",\n"
        << "  \"checks\":{"
        << "\"analysis_compatible\":" << (check.analysis_compatible ? "true" : "false") << ','
        << "\"baseline_unchanged\":" << (check.baseline_unchanged ? "true" : "false") << ','
        << "\"scope_ok\":" << (check.scope_ok ? "true" : "false") << ','
        << "\"protected_state_ok\":" << (check.protected_state_ok ? "true" : "false") << ','
        << "\"no_new_verified_findings\":" << (check.no_new_verified_findings ? "true" : "false") << ','
        << "\"source_non_growing\":" << (check.source_non_growing ? "true" : "false") << ','
        << "\"clone_pressure_non_growing\":" << (check.clone_pressure_non_growing ? "true" : "false") << ','
        << "\"target_improved\":" << (check.target_improved ? "true" : "false") << "},\n"
        << "  \"delta\":" << delta_json(check.delta) << ",\n"
        << "  \"changed_files\":" << file_array_json(check.changed_files) << ",\n"
        << "  \"out_of_scope_files\":" << file_array_json(check.out_of_scope_files) << ",\n"
        << "  \"protected_changed_files\":" << file_array_json(check.protected_changed_files) << ",\n"
        << "  \"new_verified_findings\":[";
    for (std::size_t i = 0; i < check.new_verified_findings.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(check.new_verified_findings[i]) << '"';
    }
    out << "],\n  \"violations\":[";
    for (std::size_t i = 0; i < check.violations.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(check.violations[i]) << '"';
    }
    out << "],\n  \"next_action\":\"" << escape_json(check.next_action) << "\"\n}";
    return out.str();
}

std::string mission_gate_json(const MissionGateResult &result) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"dryc.mission-gate.v1\",\n"
        << "  \"evidence_id\":\"" << escape_json(result.evidence_id) << "\",\n"
        << "  \"passed\":" << (result.passed ? "true" : "false") << ",\n"
        << "  \"mission\":" << mission_json(result.mission) << ",\n"
        << "  \"analysis\":" << mission_check_json(result.mission, result.check) << ",\n"
        << "  \"verification\":" << verification_json(result.verification) << "\n}";
    return out.str();
}

} // namespace dryc
