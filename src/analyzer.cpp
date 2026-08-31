#include "dryc/analyzer.hpp"
#include "dryc/project.hpp"
#include "dryc/canonical.hpp"
#include "dryc/report.hpp"
#include "dryc/fingerprint.hpp"
#include "dryc/semantic.hpp"
#include "dryc/token_index.hpp"
#include "dryc/incremental.hpp"
#include "dryc/oracle.hpp"
#include "dryc/transaction.hpp"
#include "dryc/platform.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <limits>
#include <fstream>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace dryc {
namespace {

struct FileText {
    SourceFile meta;
    std::string bytes;
    std::vector<std::uint32_t> line_starts;
};

struct WindowKey {
    std::uint64_t primary{};
    std::uint64_t guard{};
    auto operator<=>(const WindowKey &) const = default;
};
static_assert(sizeof(WindowKey) == 16, "lexical window identity must remain compact");

struct WindowOccurrence {
    std::uint32_t file_index{};
    std::uint32_t line_begin{};
    std::uint32_t line_end{};
};

struct WindowRecord {
    WindowKey key;
    WindowOccurrence occurrence;
};

struct WindowCacheStats {
    std::size_t hits{};
    std::size_t misses{};
    std::size_t writes{};
    std::size_t keys_considered{};
};

struct CachedWindow {
    std::uint32_t line_begin{};
    std::uint32_t line_end{};
    WindowKey key;
};

bool is_c_source(const std::filesystem::path &path) {
    const auto ext = path.extension().string();
    return ext == ".c" || ext == ".h";
}

bool ignored_directory(const std::filesystem::path &path,
                       const ScanOptions &options) {
    const std::string name = path.filename().string();
    if (name == ".git" || name == ".dryc" || name == ".cache" ||
        name == "build" || name == "out" || name == "dist" ||
        name == "node_modules") return true;
    if (name.rfind("cmake-build-", 0) == 0 || name.rfind("build-", 0) == 0) return true;
    return std::find(options.excluded_directories.begin(),
                     options.excluded_directories.end(), name) !=
           options.excluded_directories.end();
}

std::string_view trim_view(std::string_view input) {
    std::size_t begin = 0;
    while (begin < input.size() && std::isspace(static_cast<unsigned char>(input[begin]))) ++begin;
    std::size_t end = input.size();
    while (end > begin && std::isspace(static_cast<unsigned char>(input[end - 1]))) --end;
    return input.substr(begin, end - begin);
}


std::string collapse_space(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    bool pending_space = false;
    for (const char ch : input) {
        if (std::isspace(static_cast<unsigned char>(ch))) {
            pending_space = !out.empty();
            continue;
        }
        if (pending_space) {
            out.push_back(' ');
            pending_space = false;
        }
        out.push_back(ch);
    }
    return out;
}

std::string normalize_line(std::string_view input) {
    // Cycle 01 intentionally uses a conservative lexical normalization.
    // Clang AST normalization replaces this in Cycle 02.
    std::string out;
    out.reserve(input.size());
    bool in_string = false;
    bool in_char = false;
    bool escape = false;

    for (std::size_t i = 0; i < input.size();) {
        const char ch = input[i];

        if (in_string) {
            if (escape) {
                escape = false;
            } else if (ch == '\\') {
                escape = true;
            } else if (ch == '"') {
                in_string = false;
                out += "$str";
            }
            ++i;
            continue;
        }
        if (in_char) {
            if (escape) {
                escape = false;
            } else if (ch == '\\') {
                escape = true;
            } else if (ch == '\'') {
                in_char = false;
                out += "$char";
            }
            ++i;
            continue;
        }
        if (ch == '"') {
            in_string = true;
            ++i;
            continue;
        }
        if (ch == '\'') {
            in_char = true;
            ++i;
            continue;
        }
        if (std::isalpha(static_cast<unsigned char>(ch)) || ch == '_') {
            std::size_t end = i + 1;
            while (end < input.size()) {
                const char c = input[end];
                if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_') {
                    break;
                }
                ++end;
            }
            const std::string_view word = input.substr(i, end - i);
            static constexpr std::string_view keywords[] = {
                "auto", "break", "case", "char", "const", "continue", "default",
                "do", "double", "else", "enum", "extern", "float", "for", "goto",
                "if", "inline", "int", "long", "register", "restrict", "return",
                "short", "signed", "sizeof", "static", "struct", "switch", "typedef",
                "union", "unsigned", "void", "volatile", "while", "_Atomic", "_Bool"
            };
            const bool keyword = std::find(std::begin(keywords), std::end(keywords), word) != std::end(keywords);
            out += keyword ? std::string(word) : "$id";
            i = end;
            continue;
        }
        if (std::isdigit(static_cast<unsigned char>(ch))) {
            std::size_t end = i + 1;
            while (end < input.size()) {
                const char c = input[end];
                if (!std::isalnum(static_cast<unsigned char>(c)) && c != '.' && c != '_') {
                    break;
                }
                ++end;
            }
            out += "$num";
            i = end;
            continue;
        }
        out.push_back(ch);
        ++i;
    }
    return collapse_space(out);
}

std::string_view line_view(const FileText &file, std::size_t index) {
    if (index >= file.line_starts.size()) return {};
    const std::size_t begin = file.line_starts[index];
    std::size_t end = index + 1 < file.line_starts.size()
        ? static_cast<std::size_t>(file.line_starts[index + 1])
        : file.bytes.size();
    while (end > begin && (file.bytes[end - 1] == '\n' || file.bytes[end - 1] == '\r')) --end;
    return std::string_view(file.bytes).substr(begin, end - begin);
}

FileText read_file(const std::filesystem::path &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read " + path.string());

    FileText result;
    result.meta.path = path;
    result.meta.bytes = static_cast<std::size_t>(std::filesystem::file_size(path));
    if (result.meta.bytes > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
        throw std::runtime_error("source file exceeds Cycle 22 compact offset limit: " + path.string());
    }
    result.bytes.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    if (!result.bytes.empty()) {
        result.line_starts.push_back(0);
        for (std::size_t i = 0; i < result.bytes.size(); ++i) {
            if (result.bytes[i] == '\n' && i + 1 < result.bytes.size()) {
                result.line_starts.push_back(static_cast<std::uint32_t>(i + 1));
            }
        }
    }
    result.meta.lines = result.line_starts.size();
    result.meta.content_fingerprint = file_fingerprint(path);
    return result;
}

std::size_t nonblank_count(const FileText &file, std::size_t begin, std::size_t count) {
    std::size_t result = 0;
    for (std::size_t i = 0; i < count; ++i) {
        if (!trim_view(line_view(file, begin + i)).empty()) ++result;
    }
    return result;
}

std::string preview_window(const FileText &file, std::size_t begin, std::size_t count) {
    for (std::size_t i = 0; i < count; ++i) {
        const auto value = trim_view(line_view(file, begin + i));
        if (!value.empty()) return value.size() > 78 ? std::string(value.substr(0, 75)) + "..." : std::string(value);
    }
    return {};
}

void hash_bytes(std::uint64_t &state, std::string_view text) {
    for (const unsigned char byte : text) {
        state ^= static_cast<std::uint64_t>(byte);
        state *= 1099511628211ULL;
    }
    state ^= static_cast<std::uint64_t>('\n');
    state *= 1099511628211ULL;
}

WindowKey window_identity(const FileText &file, std::size_t begin, std::size_t count,
                          bool normalized, std::size_t &logical_bytes) {
    std::uint64_t primary = 1469598103934665603ULL;
    std::uint64_t guard = 1099511628211ULL ^ 0x9e3779b97f4a7c15ULL;
    logical_bytes = 0;
    for (std::size_t i = 0; i < count; ++i) {
        const auto line = line_view(file, begin + i);
        const std::string value = normalized ? normalize_line(line) : collapse_space(trim_view(line));
        logical_bytes += value.size() + 1;
        hash_bytes(primary, value);
        // independent seed plus position mixing protects the compact identity
        guard ^= static_cast<std::uint64_t>(i + 1) * 0x9e3779b97f4a7c15ULL;
        hash_bytes(guard, value);
    }
    return WindowKey{primary, guard};
}

std::string window_cache_key(const FileText &file,
                             const ScanOptions &options,
                             bool normalized) {
    return stable_fingerprint(std::vector<std::string>{
        "windows-v3",
        file.meta.content_fingerprint,
        std::to_string(options.window_lines),
        std::to_string(options.minimum_nonblank_lines),
        normalized ? "normalized" : "exact",
    });
}

std::string window_cache_checksum(const std::vector<CachedWindow> &windows) {
    std::vector<std::string> parts;
    parts.reserve(windows.size() + 1);
    parts.push_back("windows-v3");
    for (const auto &window : windows) {
        parts.push_back(std::to_string(window.line_begin) + "\x1f" +
                        std::to_string(window.line_end) + "\x1f" +
                        std::to_string(window.key.primary) + "\x1f" +
                        std::to_string(window.key.guard));
    }
    return stable_fingerprint(parts);
}

bool load_window_cache(const std::filesystem::path &path,
                       std::vector<CachedWindow> &windows) {
    std::ifstream in(path);
    if (!in) return false;
    std::string magic;
    std::getline(in, magic);
    if (magic != "DRYC_WINDOWS_V3") return false;
    std::string expected_checksum;
    std::getline(in, expected_checksum);
    if (expected_checksum.empty()) return false;
    std::size_t count = 0;
    if (!(in >> count) || count > 10'000'000) return false;
    std::vector<CachedWindow> loaded;
    loaded.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        std::uint64_t begin = 0, end = 0;
        CachedWindow window;
        if (!(in >> begin >> end >> window.key.primary >> window.key.guard)) return false;
        if (begin == 0 || end < begin || end > std::numeric_limits<std::uint32_t>::max()) return false;
        window.line_begin = static_cast<std::uint32_t>(begin);
        window.line_end = static_cast<std::uint32_t>(end);
        loaded.push_back(window);
    }
    std::string trailing;
    if (in >> trailing) return false;
    if (window_cache_checksum(loaded) != expected_checksum) return false;
    windows = std::move(loaded);
    return true;
}

bool save_window_cache(const std::filesystem::path &path,
                       const std::vector<CachedWindow> &windows) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) return false;
    auto temporary = path; temporary += ".tmp";
    {
        std::ofstream out(temporary, std::ios::trunc);
        if (!out) return false;
        out << "DRYC_WINDOWS_V3\n" << window_cache_checksum(windows) << '\n' << windows.size() << '\n';
        for (const auto &window : windows) {
            out << window.line_begin << ' ' << window.line_end << ' '
                << window.key.primary << ' ' << window.key.guard << '\n';
        }
        if (!out) { out.close(); std::filesystem::remove(temporary, ec); return false; }
    }
    std::filesystem::rename(temporary, path, ec);
    if (!ec) return true;
    ec.clear(); std::filesystem::remove(path, ec); ec.clear();
    std::filesystem::rename(temporary, path, ec);
    if (ec) { std::filesystem::remove(temporary, ec); return false; }
    return true;
}

std::vector<CachedWindow> compute_windows(const FileText &file,
                                          const ScanOptions &options,
                                          bool normalized) {
    std::vector<CachedWindow> windows;
    if (file.line_starts.size() < options.window_lines) return windows;
    windows.reserve(file.line_starts.size() - options.window_lines + 1);
    for (std::size_t begin = 0; begin + options.window_lines <= file.line_starts.size(); ++begin) {
        if (nonblank_count(file, begin, options.window_lines) < options.minimum_nonblank_lines) continue;
        std::size_t logical_bytes = 0;
        const WindowKey key = window_identity(file, begin, options.window_lines, normalized, logical_bytes);
        if (logical_bytes < 80) continue;
        if (begin + options.window_lines > std::numeric_limits<std::uint32_t>::max()) {
            throw std::runtime_error("source file has too many lines for compact lexical coordinates");
        }
        windows.push_back(CachedWindow{static_cast<std::uint32_t>(begin + 1),
                                       static_cast<std::uint32_t>(begin + options.window_lines), key});
    }
    return windows;
}

void collect_windows(const std::vector<FileText> &files,
                     const ScanOptions &options,
                     bool normalized,
                     std::vector<WindowRecord> &records,
                     const std::filesystem::path &cache_directory,
                     WindowCacheStats &stats) {
    for (std::size_t file_index = 0; file_index < files.size(); ++file_index) {
        if (file_index > std::numeric_limits<std::uint32_t>::max()) {
            throw std::runtime_error("too many source files for compact lexical coordinates");
        }
        const auto &file = files[file_index];
        std::vector<CachedWindow> windows;
        bool loaded = false;
        std::filesystem::path cache_path;
        if (!cache_directory.empty()) {
            cache_path = cache_directory / (window_cache_key(file, options, normalized) + ".win");
            loaded = load_window_cache(cache_path, windows);
            if (loaded) ++stats.hits; else ++stats.misses;
        }
        if (!loaded) {
            windows = compute_windows(file, options, normalized);
            if (!cache_path.empty() && save_window_cache(cache_path, windows)) ++stats.writes;
        }
        records.reserve(records.size() + windows.size());
        for (const auto &window : windows) {
            records.push_back(WindowRecord{window.key, WindowOccurrence{
                static_cast<std::uint32_t>(file_index), window.line_begin, window.line_end}});
        }
    }
    std::sort(records.begin(), records.end(), [](const WindowRecord &a, const WindowRecord &b) {
        if (a.key != b.key) return a.key < b.key;
        if (a.occurrence.file_index != b.occurrence.file_index) return a.occurrence.file_index < b.occurrence.file_index;
        return a.occurrence.line_begin < b.occurrence.line_begin;
    });
}

std::filesystem::path normalized_path(const std::filesystem::path &path);

std::vector<CloneCluster> make_lexical_clusters(const std::vector<FileText> &files,
                                                const ScanOptions &options,
                                                bool include_normalized,
                                                const std::filesystem::path &cache_directory,
                                                WindowCacheStats &window_stats,
                                                const std::set<std::string> *frontier_paths = nullptr,
                                                const std::set<std::string> *affected_fingerprints = nullptr) {
    std::vector<WindowRecord> exact;
    std::vector<WindowRecord> normalized;
    collect_windows(files, options, false, exact, cache_directory, window_stats);
    if (include_normalized) collect_windows(files, options, true, normalized, cache_directory, window_stats);

    std::vector<CloneCluster> clusters;
    std::set<std::pair<std::uint32_t, std::uint32_t>> exact_starts;

    auto append_groups = [&](const std::vector<WindowRecord> &groups, CloneKind kind) {
        std::size_t group_begin = 0;
        while (group_begin < groups.size()) {
            std::size_t group_end = group_begin + 1;
            while (group_end < groups.size() && groups[group_end].key == groups[group_begin].key) ++group_end;
            if (group_end - group_begin < 2) { group_begin = group_end; continue; }

            std::vector<WindowOccurrence> distinct;
            distinct.reserve(group_end - group_begin);
            for (std::size_t pos = group_begin; pos < group_end; ++pos) {
                const auto occ = groups[pos].occurrence;
                bool overlaps_existing = false;
                for (const auto &kept : distinct) {
                    if (kept.file_index != occ.file_index) continue;
                    if (!(occ.line_end < kept.line_begin || occ.line_begin > kept.line_end)) {
                        overlaps_existing = true; break;
                    }
                }
                if (!overlaps_existing) distinct.push_back(occ);
            }
            if (distinct.size() < 2) { group_begin = group_end; continue; }
            if (kind == CloneKind::lexical_normalized) {
                bool all_exact = true;
                for (const auto &occ : distinct) {
                    if (!exact_starts.contains({occ.file_index, occ.line_begin})) { all_exact = false; break; }
                }
                if (all_exact) { group_begin = group_end; continue; }
            }

            const auto key = groups[group_begin].key;
            const std::string key_text = std::to_string(key.primary) + ":" + std::to_string(key.guard);
            const std::string group_fingerprint = stable_fingerprint(
                std::string(kind == CloneKind::exact ? "exact-v3" : "normalized-v3") + "\x1f" + key_text);
            if (frontier_paths != nullptr && affected_fingerprints != nullptr) {
                bool touches_frontier = false;
                for (const auto &occ : distinct) {
                    if (frontier_paths->contains(normalized_path(files[occ.file_index].meta.path).string())) {
                        touches_frontier = true; break;
                    }
                }
                if (!touches_frontier && !affected_fingerprints->contains(group_fingerprint)) {
                    group_begin = group_end; continue;
                }
            }
            ++window_stats.keys_considered;

            CloneCluster cluster;
            cluster.kind = kind;
            cluster.evidence_kinds = {kind};
            cluster.lines = options.window_lines;
            cluster.estimated_removable_lines = options.window_lines * (distinct.size() - 1);
            cluster.confidence = kind == CloneKind::exact ? 1.0 : 0.86;
            cluster.concept_label = kind == CloneKind::exact ? "identical source" : "lexically normalized structure";
            cluster.preview = preview_window(files[distinct.front().file_index], distinct.front().line_begin - 1,
                                             options.window_lines);
            cluster.fingerprint = group_fingerprint;
            std::vector<std::string> support_parts{"lexical-contribution-support-v2", cluster.fingerprint};
            std::vector<std::string> support_paths;
            support_paths.reserve(distinct.size());
            for (const auto &occ : distinct) {
                cluster.locations.push_back(CloneLocation{files[occ.file_index].meta.path, occ.line_begin, occ.line_end});
                support_paths.push_back(files[occ.file_index].meta.path.lexically_normal().string());
                if (kind == CloneKind::exact) exact_starts.insert({occ.file_index, occ.line_begin});
            }
            std::sort(support_paths.begin(), support_paths.end());
            for (const auto &path : support_paths) support_parts.push_back("P:" + path);
            cluster.support_identity = stable_fingerprint(support_parts);
            clusters.push_back(std::move(cluster));
            group_begin = group_end;
        }
    };

    append_groups(exact, CloneKind::exact);
    if (include_normalized) append_groups(normalized, CloneKind::lexical_normalized);

    std::sort(clusters.begin(), clusters.end(), [](const CloneCluster &a, const CloneCluster &b) {
        if (a.estimated_removable_lines != b.estimated_removable_lines) return a.estimated_removable_lines > b.estimated_removable_lines;
        if (a.kind != b.kind) return a.kind == CloneKind::exact;
        if (a.locations.size() != b.locations.size()) return a.locations.size() > b.locations.size();
        if (a.fingerprint != b.fingerprint) return a.fingerprint < b.fingerprint;
        return a.preview < b.preview;
    });

    std::vector<CloneCluster> filtered;
    for (auto &cluster : clusters) {
        bool redundant = false;
        if (cluster.locations.size() >= 2) {
            for (const auto &kept : filtered) {
                if (kept.kind != cluster.kind || kept.locations.size() < 2) continue;
                const auto &a = cluster.locations[0]; const auto &b = cluster.locations[1];
                const auto &ka = kept.locations[0]; const auto &kb = kept.locations[1];
                if (a.path == ka.path && b.path == kb.path) {
                    const auto da = a.line_begin > ka.line_begin ? a.line_begin - ka.line_begin : ka.line_begin - a.line_begin;
                    const auto db = b.line_begin > kb.line_begin ? b.line_begin - kb.line_begin : kb.line_begin - b.line_begin;
                    if (da < options.window_lines && db < options.window_lines) { redundant = true; break; }
                }
            }
        }
        if (!redundant) filtered.push_back(std::move(cluster));
    }
    for (std::size_t i = 0; i < filtered.size(); ++i) filtered[i].id = i + 1;
    return filtered;
}


std::filesystem::path normalized_path(const std::filesystem::path &path) {
    std::error_code ec;
    auto result = std::filesystem::weakly_canonical(path, ec);
    if (!ec) return result;
    result = std::filesystem::absolute(path, ec);
    return ec ? path.lexically_normal() : result.lexically_normal();
}

std::string correspondence_key(const CloneCluster &cluster,
                               const std::filesystem::path &root) {
    std::vector<std::string> paths;
    paths.reserve(cluster.locations.size());
    const auto base = normalized_path(std::filesystem::is_regular_file(root) ? root.parent_path() : root);
    for (const auto &location : cluster.locations) {
        auto path = normalized_path(location.path);
        std::error_code ec;
        auto relative = std::filesystem::relative(path, base, ec);
        paths.push_back(ec ? path.string() : relative.string());
    }
    std::sort(paths.begin(), paths.end());
    paths.erase(std::unique(paths.begin(), paths.end()), paths.end());

    std::vector<std::string> parts{"finding-correspondence-v2"};
    if (!cluster.semantic_roles.empty()) {
        auto roles = cluster.semantic_roles;
        std::sort(roles.begin(), roles.end());
        roles.erase(std::unique(roles.begin(), roles.end()), roles.end());
        parts.push_back("semantic-roles");
        parts.insert(parts.end(), roles.begin(), roles.end());
    } else {
        parts.push_back("physical-surface");
        parts.insert(parts.end(), paths.begin(), paths.end());
    }
    parts.push_back("occ=" + std::to_string(cluster.locations.size()));
    parts.push_back("span-bucket=" + std::to_string(cluster.lines / 4));
    return stable_fingerprint(parts);
}

std::string source_tree_fingerprint(const std::vector<SourceFile> &files,
                                    const std::filesystem::path &root) {
    std::vector<std::string> parts{"dryc-source-tree-v1"};
    const auto base = normalized_path(std::filesystem::is_regular_file(root) ? root.parent_path() : root);
    for (const auto &file : files) {
        std::error_code ec;
        const auto absolute = normalized_path(file.path);
        const auto relative = std::filesystem::relative(absolute, base, ec);
        parts.push_back((ec ? absolute.string() : relative.string()) + "=" + file.content_fingerprint);
    }
    return stable_fingerprint(parts);
}

bool contributes_to_clone_surface(const CloneCluster &cluster) {
    const auto strong = [](CloneKind kind) {
        return kind == CloneKind::exact || kind == CloneKind::lexical_normalized ||
               kind == CloneKind::ast_structural || kind == CloneKind::clang_type2;
    };
    if (strong(cluster.kind)) return true;
    return std::any_of(cluster.evidence_kinds.begin(), cluster.evidence_kinds.end(), strong);
}

std::size_t duplicate_surface_lines(const std::vector<CloneCluster> &clusters) {
    std::map<std::filesystem::path, std::vector<std::pair<std::size_t, std::size_t>>> by_file;
    for (const auto &cluster : clusters) {
        if (!contributes_to_clone_surface(cluster)) continue;
        for (const auto &location : cluster.locations) {
            if (location.line_end < location.line_begin) continue;
            // Lexical and Clang backends may spell the same file differently
            // (relative path vs absolute path).  Canonicalize only the metric key
            // so a multi-signal finding cannot count the same physical lines twice.
            by_file[normalized_path(location.path)].push_back({location.line_begin, location.line_end});
        }
    }

    std::size_t total = 0;
    for (auto &[path, intervals] : by_file) {
        (void)path;
        if (intervals.empty()) continue;
        std::sort(intervals.begin(), intervals.end());
        std::size_t begin = intervals.front().first;
        std::size_t end = intervals.front().second;
        for (std::size_t i = 1; i < intervals.size(); ++i) {
            const auto [next_begin, next_end] = intervals[i];
            if (next_begin <= end + 1) {
                end = std::max(end, next_end);
            } else {
                total += end - begin + 1;
                begin = next_begin;
                end = next_end;
            }
        }
        total += end - begin + 1;
    }
    return total;
}

std::string lexical_detector_contract(const ScanOptions &options) {
    return stable_fingerprint(std::vector<std::string>{
        "lexical-detector-contract-v1",
        std::to_string(options.window_lines),
        std::to_string(options.minimum_nonblank_lines),
        std::string("token-index=") + (options.token_index_enabled ? "on" : "off"),
        std::to_string(options.token_index.gram_tokens),
        std::to_string(options.token_index.winnow_window),
        std::to_string(options.token_index.minimum_span_lines),
        std::to_string(options.token_index.minimum_match_tokens),
        std::to_string(options.token_index.max_anchor_frequency),
        std::to_string(options.token_index.max_candidates),
    });
}

std::string semantic_detector_contract(const SemanticIndex &semantic) {
    return stable_fingerprint(std::vector<std::string>{
        "semantic-detector-contract-v1",
        backend_name(semantic.backend),
        semantic.compilation_database_fingerprint,
        semantic.toolchain_identity,
    });
}

std::string analysis_contract(const SemanticIndex &semantic, const ScanOptions &options) {
    return stable_fingerprint(std::vector<std::string>{
        "dryc-analysis-schema-v17",
        backend_name(semantic.backend),
        semantic.compilation_database_fingerprint,
        semantic.toolchain_identity,
        std::to_string(options.window_lines),
        std::to_string(options.minimum_nonblank_lines),
        std::string("token-index=") + (options.token_index_enabled ? "on" : "off"),
        "token-index-v9:k" + std::to_string(options.token_index.gram_tokens) +
            ":w" + std::to_string(options.token_index.winnow_window) +
            ":min" + std::to_string(options.token_index.minimum_span_lines) +
            ":mintok" + std::to_string(options.token_index.minimum_match_tokens) +
            ":max" + std::to_string(options.token_index.max_anchor_frequency) +
            ":cap" + std::to_string(options.token_index.max_candidates) +
            ":rolling64:maximal:cache-tk02",
    });
}

bool lexical_replay_kind(CloneKind kind) {
    return kind == CloneKind::exact || kind == CloneKind::lexical_normalized;
}

bool semantic_replay_kind(CloneKind kind) {
    return kind == CloneKind::ast_structural || kind == CloneKind::clang_type2 ||
           kind == CloneKind::knowledge_candidate;
}

bool token_replay_kind(CloneKind kind) {
    return kind == CloneKind::token_indexed;
}

using KindPredicate = bool (*)(CloneKind);

std::set<std::string> support_ids_for_family(const IncrementalPlan &plan,
                                             const CanonicalReplaySnapshot &replay,
                                             KindPredicate predicate) {
    std::set<std::string> requested(plan.affected_detector_support.begin(),
                                    plan.affected_detector_support.end());
    std::set<std::string> result;
    for (const auto &contribution : replay.contributions) {
        if (predicate(contribution.kind) && requested.contains(contribution.support_identity)) {
            result.insert(contribution.support_identity);
        }
    }
    return result;
}

bool support_closure_complete(const IncrementalPlan &plan,
                              const CanonicalReplaySnapshot &replay,
                              KindPredicate predicate) {
    std::set<std::string> available;
    std::set<std::string> recorded_support;
    for (const auto &record : replay.support_records) {
        if (predicate(record.kind)) recorded_support.insert(record.support_identity);
    }
    for (const auto &contribution : replay.contributions) {
        if (!predicate(contribution.kind)) continue;
        if (contribution.support_identity.empty() ||
            !recorded_support.contains(contribution.support_identity)) return false;
        available.insert(contribution.support_identity);
    }
    for (const auto &support : plan.affected_detector_support) {
        auto found = std::find_if(replay.support_records.begin(), replay.support_records.end(),
            [&](const DetectorContributionSupport &record) {
                return record.support_identity == support && predicate(record.kind);
            });
        if (found != replay.support_records.end() && !available.contains(support)) return false;
    }
    return true;
}

std::set<std::string> affected_fingerprints(const CanonicalReplaySnapshot &replay,
                                            const std::set<std::string> &affected_support,
                                            KindPredicate predicate) {
    std::set<std::string> result;
    for (const auto &contribution : replay.contributions) {
        if (predicate(contribution.kind) && affected_support.contains(contribution.support_identity)) {
            result.insert(contribution.fingerprint);
        }
    }
    return result;
}

std::set<std::string> detector_frontier_paths(const IncrementalPlan &plan) {
    std::set<std::string> result;
    for (const auto &change : plan.source_changes) {
        result.insert(normalized_path(change.path).string());
    }
    for (const auto &tu : plan.affected_translation_units) {
        result.insert(normalized_path(tu).string());
    }
    return result;
}

std::set<std::string> detector_frontier_symbols(const IncrementalPlan &plan) {
    return {plan.affected_symbols.begin(), plan.affected_symbols.end()};
}

bool semantic_reparse_within_frontier(const SemanticIndex &semantic,
                                      const std::set<std::string> &frontier_paths) {
    for (const auto &path : semantic.translation_unit_paths_reparsed) {
        if (!frontier_paths.contains(normalized_path(path).string())) return false;
    }
    return true;
}

bool contribution_touches_frontier(const CloneCluster &cluster,
                                   const std::set<std::string> &paths,
                                   const std::set<std::string> &symbols) {
    for (const auto &location : cluster.locations) {
        if (paths.contains(normalized_path(location.path).string())) return true;
    }
    return std::any_of(cluster.semantic_roles.begin(), cluster.semantic_roles.end(),
                       [&](const std::string &role) { return symbols.contains(role); });
}

void replay_unaffected_family(const CanonicalReplaySnapshot &replay,
                              const std::set<std::string> &affected_support,
                              KindPredicate predicate,
                              std::vector<CloneCluster> &out,
                              ScanReport &report) {
    for (const auto &contribution : replay.contributions) {
        if (!predicate(contribution.kind) || affected_support.contains(contribution.support_identity)) continue;
        out.push_back(contribution);
        ++report.detector_contributions_replayed;
    }
}

void append_affected_current(std::vector<CloneCluster> current,
                             const std::set<std::string> &affected_fingerprints_set,
                             const std::set<std::string> &frontier_paths,
                             const std::set<std::string> &frontier_symbols,
                             std::vector<CloneCluster> &out,
                             ScanReport &report) {
    for (auto &contribution : current) {
        if (!affected_fingerprints_set.contains(contribution.fingerprint) &&
            !contribution_touches_frontier(contribution, frontier_paths, frontier_symbols)) {
            continue;
        }
        out.push_back(std::move(contribution));
        ++report.detector_contributions_executed;
    }
}

void append_fallback_reason(std::string &target, std::string_view reason) {
    if (reason.empty()) return;
    if (!target.empty()) target += "; ";
    target += reason;
}

} // namespace

const char *phase_name(ScanPhase phase) {
    switch (phase) {
        case ScanPhase::discover: return "discover";
        case ScanPhase::read: return "read";
        case ScanPhase::parse: return "parse";
        case ScanPhase::fingerprint: return "fingerprint";
        case ScanPhase::cluster: return "cluster";
        case ScanPhase::rank: return "rank";
    }
    return "unknown";
}

ScanReport scan_tree_impl(const std::filesystem::path &root,
                          const ScanOptions &options,
                          ProgressCallback progress,
                          bool allow_oracle) {
    if (!std::filesystem::exists(root)) {
        throw std::runtime_error("path does not exist: " + root.string());
    }

    if (progress) progress(ScanPhase::discover, 0, 0, root.string());

    std::vector<std::filesystem::path> paths;
    if (std::filesystem::is_regular_file(root)) {
        if (is_c_source(root)) paths.push_back(root);
    } else {
        std::filesystem::recursive_directory_iterator it(
            root, std::filesystem::directory_options::skip_permission_denied);
        const std::filesystem::recursive_directory_iterator end;
        for (; it != end; ++it) {
            const auto &entry = *it;
            if (entry.is_directory() && ignored_directory(entry.path(), options)) {
                it.disable_recursion_pending();
                continue;
            }
            if (!entry.is_regular_file()) continue;
            if (is_c_source(entry.path())) paths.push_back(entry.path());
        }
    }
    std::sort(paths.begin(), paths.end());
    if (progress) progress(ScanPhase::discover, paths.size(), paths.size(), "C source files");

    std::vector<FileText> texts;
    texts.reserve(paths.size());
    for (std::size_t i = 0; i < paths.size(); ++i) {
        if (progress) progress(ScanPhase::read, i, paths.size(), paths[i].filename().string());
        texts.push_back(read_file(paths[i]));
    }
    if (progress) progress(ScanPhase::read, paths.size(), paths.size(), "source loaded");

    ScanReport report;
    report.root = root;
    report.settings.backend_request = options.backend == BackendPreference::clang ? "clang" :
        (options.backend == BackendPreference::lexical ? "lexical" : "auto");
    report.settings.cache_enabled = options.persistent_cache;
    report.settings.token_index_enabled = options.token_index_enabled;
    report.settings.verify_incremental = options.verify_incremental;
    report.settings.oracle_fail_closed = options.oracle_fail_closed;
    report.settings.window_lines = options.window_lines;
    report.settings.minimum_nonblank_lines = options.minimum_nonblank_lines;
    report.settings.max_findings_display = options.max_clusters;
    report.settings.token_gram = options.token_index.gram_tokens;
    report.settings.token_winnow = options.token_index.winnow_window;
    report.settings.token_min_lines = options.token_index.minimum_span_lines;
    report.settings.token_min_tokens = options.token_index.minimum_match_tokens;
    report.settings.token_max_frequency = options.token_index.max_anchor_frequency;
    report.settings.token_max_candidates = options.token_index.max_candidates;
    report.settings.compilation_database_override = options.compilation_database;
    report.settings.excluded_directories = options.excluded_directories;
    report.settings.configuration_sources = options.configuration_sources;
    for (const auto &text : texts) {
        report.files.push_back(text.meta);
        report.total_bytes += text.meta.bytes;
        report.total_lines += text.meta.lines;
    }
    report.source_tree_fingerprint = source_tree_fingerprint(report.files, root);

    ProjectInfo project = inspect_project(root);
    if (!options.compilation_database.empty()) {
        auto explicit_database = options.compilation_database;
        if (std::filesystem::is_directory(explicit_database)) {
            explicit_database /= "compile_commands.json";
        }
        if (!std::filesystem::is_regular_file(explicit_database)) {
            throw std::runtime_error("compilation database not found: " + explicit_database.string());
        }
        project.compilation_database = explicit_database;
    }
    const bool wants_clang = options.backend != BackendPreference::lexical;
    const bool require_clang = options.backend == BackendPreference::clang;
    const bool use_clang = wants_clang && clang_backend_compiled();

    if (require_clang && !clang_backend_compiled()) {
        throw std::runtime_error("clang backend requested but dryc was built without Clang LibTooling");
    }

    if (progress) {
        progress(ScanPhase::parse, 0, report.files.size(),
                 use_clang ? "typed C syntax" : "lexical fallback");
    }

    if (use_clang) {
        std::filesystem::path semantic_cache;
        if (options.persistent_cache) {
            const auto state_root = std::filesystem::is_regular_file(root) ? root.parent_path() : root;
            semantic_cache = state_root / ".dryc" / "cache" / "semantic-v1";
        }
        report.semantic = build_semantic_index(
            root, project.compilation_database, report.files, semantic_cache);
        if (!report.semantic.available && require_clang) {
            throw std::runtime_error(report.semantic.backend_detail);
        }
    } else {
        report.semantic.backend = AnalysisBackend::lexical;
        report.semantic.available = true;
        report.semantic.backend_detail = clang_backend_compiled()
            ? "lexical backend selected"
            : "lexical fallback; native Clang backend unavailable in this build";
        report.semantic.compilation_database = project.compilation_database;
    }
    if (progress) {
        const std::size_t parsed = use_clang ? report.semantic.translation_units : report.files.size();
        progress(ScanPhase::parse, parsed, parsed,
                 use_clang ? "AST index ready" : "lexical model ready");
    }

    const auto previous_graph = load_project_graph(root);
    std::optional<IncrementalPlan> incremental_plan;
    if (previous_graph) {
        incremental_plan = build_incremental_plan(root, *previous_graph, 1);
        report.incremental_graph_available = true;
        report.incremental_source_changes = incremental_plan->source_changes.size();
        report.incremental_frontier_findings = incremental_plan->affected_findings.size();
        report.incremental_planned_reusable_findings = incremental_plan->reusable_findings.size();
        report.detector_predicted_support = incremental_plan->affected_detector_support.size();
    }

    report.lexical_detector_fingerprint = lexical_detector_contract(options);
    report.semantic_detector_fingerprint = semantic_detector_contract(report.semantic);
    report.analysis_fingerprint = analysis_contract(report.semantic, options);

    if (progress) progress(ScanPhase::fingerprint, 0, report.files.size(), "building clone identities");

    // Exact source clones remain a cheap precision-first signal. Near-miss
    // retrieval no longer depends on every fixed line window: Cycle 06 adds a
    // normalized token k-gram index with winnowing, so candidate generation is
    // proportional to indexed source rather than pairwise comparison.
    TokenIndexStats token_stats;
    WindowCacheStats window_stats;
    std::filesystem::path token_cache;
    std::filesystem::path window_cache;
    if (options.persistent_cache) {
        const auto state_root = std::filesystem::is_regular_file(root) ? root.parent_path() : root;
        token_cache = state_root / ".dryc" / "cache" / "tokens-v1";
        window_cache = state_root / ".dryc" / "cache" / "windows-v3";
    }
    std::vector<CloneCluster> contributions;
    const bool source_inputs_unchanged = incremental_plan && incremental_plan->source_changes.empty();
    const bool source_inputs_dirty = incremental_plan && !incremental_plan->source_changes.empty();
    std::optional<CanonicalReplaySnapshot> replay;
    if (options.persistent_cache && previous_graph) {
        replay = load_current_canonical_replay(root);
    }

    const bool lexical_contract_matches = replay && previous_graph &&
        !previous_graph->detector_execution.lexical_fingerprint.empty() &&
        previous_graph->detector_execution.lexical_fingerprint == report.lexical_detector_fingerprint;
    const bool semantic_contract_matches = replay && previous_graph &&
        !previous_graph->detector_execution.semantic_fingerprint.empty() &&
        previous_graph->detector_execution.semantic_fingerprint == report.semantic_detector_fingerprint;
    const bool replay_lexical = source_inputs_unchanged && lexical_contract_matches;
    const bool replay_semantic = source_inputs_unchanged && semantic_contract_matches &&
        report.semantic.translation_units_reparsed == 0;

    std::set<std::string> frontier_paths;
    std::set<std::string> frontier_symbols;
    std::set<std::string> lexical_affected_support;
    std::set<std::string> token_affected_support;
    std::set<std::string> semantic_affected_support;
    std::set<std::string> lexical_affected_fingerprints;
    std::set<std::string> token_affected_fingerprints;
    std::set<std::string> semantic_affected_fingerprints;
    bool partial_lexical = false;
    bool partial_token = false;
    bool partial_semantic = false;

    if (source_inputs_dirty && incremental_plan && replay) {
        frontier_paths = detector_frontier_paths(*incremental_plan);
        frontier_symbols = detector_frontier_symbols(*incremental_plan);
        if (lexical_contract_matches &&
            support_closure_complete(*incremental_plan, *replay, lexical_replay_kind)) {
            partial_lexical = true;
            lexical_affected_support = support_ids_for_family(
                *incremental_plan, *replay, lexical_replay_kind);
            lexical_affected_fingerprints = affected_fingerprints(
                *replay, lexical_affected_support, lexical_replay_kind);
        }
        if (lexical_contract_matches && options.token_index_enabled &&
            support_closure_complete(*incremental_plan, *replay, token_replay_kind)) {
            partial_token = true;
            token_affected_support = support_ids_for_family(
                *incremental_plan, *replay, token_replay_kind);
            token_affected_fingerprints = affected_fingerprints(
                *replay, token_affected_support, token_replay_kind);
        }
        // Cycle 19 native boundary: CloneDetector is instantiated per TU inside the
        // semantic shard builder.  Reused shards therefore replay unchanged native
        // clone evidence, while only reparsed/invalidated TUs execute CloneDetector.
        // Authorize contribution replay only when every reparsed TU is already in
        // the graph-derived frontier and the previous semantic support journal is
        // complete. Missing evidence still fails closed to full semantic grouping.
        if (semantic_contract_matches && use_clang && report.semantic.available &&
            semantic_reparse_within_frontier(report.semantic, frontier_paths) &&
            support_closure_complete(*incremental_plan, *replay, semantic_replay_kind)) {
            partial_semantic = true;
            semantic_affected_support = support_ids_for_family(
                *incremental_plan, *replay, semantic_replay_kind);
            semantic_affected_fingerprints = affected_fingerprints(
                *replay, semantic_affected_support, semantic_replay_kind);
        }
    }

    report.detector_predicted_lexical_keys = lexical_affected_fingerprints.size();
    report.detector_predicted_semantic_tus = incremental_plan
        ? incremental_plan->affected_translation_units.size() : 0;
    report.detector_actual_semantic_tus = report.semantic.translation_units_reparsed;
    report.detector_actual_native_bodies = report.semantic.native_clone_bodies_considered;

    report.detector_closure_authorized = partial_lexical || partial_token || partial_semantic;
    report.detector_partial_execution = report.detector_closure_authorized && source_inputs_dirty;
    report.semantic_support_sliced = partial_semantic;
    if (source_inputs_dirty && use_clang && report.semantic.available && !partial_semantic) {
        append_fallback_reason(report.detector_closure_fallback_reason,
                               "semantic support closure not proven for reparsed translation units");
    }
    if (source_inputs_dirty && !report.detector_closure_authorized) {
        if (!options.persistent_cache) append_fallback_reason(report.detector_closure_fallback_reason, "persistent cache disabled");
        else if (!replay) append_fallback_reason(report.detector_closure_fallback_reason, "canonical raw-contribution replay unavailable");
        else if (!lexical_contract_matches) append_fallback_reason(report.detector_closure_fallback_reason, "lexical detector contract changed");
        else append_fallback_reason(report.detector_closure_fallback_reason, "reverse-support closure could not be proven complete");
    }

    if (replay_lexical) {
        report.lexical_detector_executed = false;
        for (const auto &contribution : replay->contributions) {
            if (!lexical_replay_kind(contribution.kind)) continue;
            contributions.push_back(contribution);
            ++report.detector_contributions_replayed;
        }
    } else if (partial_lexical) {
        replay_unaffected_family(*replay, lexical_affected_support, lexical_replay_kind,
                                 contributions, report);
        auto lexical = make_lexical_clusters(texts, options, false, window_cache, window_stats,
                                             &frontier_paths, &lexical_affected_fingerprints);
        append_affected_current(std::move(lexical), lexical_affected_fingerprints,
                                frontier_paths, frontier_symbols, contributions, report);
    } else {
        const auto before = contributions.size();
        auto lexical = make_lexical_clusters(texts, options, false, window_cache, window_stats);
        contributions.insert(contributions.end(),
                             std::make_move_iterator(lexical.begin()),
                             std::make_move_iterator(lexical.end()));
        report.detector_contributions_executed += contributions.size() - before;
    }
    report.window_cache_hits = window_stats.hits;
    report.window_cache_misses = window_stats.misses;
    report.window_cache_writes = window_stats.writes;
    report.detector_actual_lexical_keys = window_stats.keys_considered;

    // Lexical windows are complete. Keep only SourceFile metadata from here on:
    // token indexing rereads files through its compact token cache, so retaining
    // every source byte would create an avoidable whole-project memory multiplier.
    for (auto &text : texts) {
        std::string{}.swap(text.bytes);
        std::vector<std::uint32_t>{}.swap(text.line_starts);
    }

    bool replayed_token = false;
    if (options.token_index_enabled && replay_lexical) {
        if (auto token_replay = load_current_token_retrieval(root)) {
            replayed_token = true;
            report.token_detector_executed = false;
            report.indexed_tokens = token_replay->tokens;
            report.indexed_grams = token_replay->grams;
            report.indexed_anchors = token_replay->anchors;
            report.token_retrieval_snapshot_loaded = true;
            report.token_retrieval_transaction_fingerprint = token_replay->transaction_fingerprint;
            report.token_retrieval_generation = token_replay->generation;
            report.token_retrieval_candidates_reused = token_replay->candidates.size();
            report.token_retrieval_candidates_total = token_replay->candidates.size();
            report.detector_contributions_replayed += token_replay->candidates.size();
            contributions.insert(contributions.end(),
                                 std::make_move_iterator(token_replay->candidates.begin()),
                                 std::make_move_iterator(token_replay->candidates.end()));
        }
    }
    if (options.token_index_enabled && !replayed_token) {
        auto indexed = indexed_token_clusters(report.files, options.token_index, &token_stats, token_cache);
        if (partial_token) {
            replay_unaffected_family(*replay, token_affected_support, token_replay_kind,
                                     contributions, report);
            append_affected_current(std::move(indexed), token_affected_fingerprints,
                                    frontier_paths, frontier_symbols, contributions, report);
        } else {
            const auto before = contributions.size();
            contributions.insert(contributions.end(),
                                 std::make_move_iterator(indexed.begin()),
                                 std::make_move_iterator(indexed.end()));
            report.detector_contributions_executed += contributions.size() - before;
        }
    } else if (!options.token_index_enabled) {
        report.token_detector_executed = false;
    }
    if (!replayed_token) {
        report.indexed_tokens = token_stats.tokens;
        report.indexed_grams = token_stats.grams;
        report.indexed_anchors = token_stats.anchors;
        report.token_cache_hits = token_stats.cache_hits;
        report.token_cache_misses = token_stats.cache_misses;
        report.token_cache_writes = token_stats.cache_writes;
        report.token_anchor_cache_hits = token_stats.anchor_cache_hits;
        report.token_anchor_cache_misses = token_stats.anchor_cache_misses;
        report.token_anchor_cache_writes = token_stats.anchor_cache_writes;
        report.token_retrieval_files_reused = token_stats.retrieval_files_reused;
        report.token_retrieval_files_rebuilt = token_stats.retrieval_files_rebuilt;
        report.token_retrieval_files_removed = token_stats.retrieval_files_removed;
        report.detector_predicted_token_pairs = token_stats.retrieval_pairs_planned;
        report.token_retrieval_pairs_reconsidered = token_stats.retrieval_pairs_reconsidered;
        report.detector_actual_token_pairs = token_stats.retrieval_pairs_reconsidered;
        report.token_retrieval_candidates_reused = token_stats.retrieval_candidates_reused;
        report.token_retrieval_candidates_rebuilt = token_stats.retrieval_candidates_rebuilt;
        report.token_retrieval_candidates_total = token_stats.retrieval_candidates_total;
        report.token_retrieval_snapshot_loaded = token_stats.retrieval_snapshot_loaded;
        report.token_retrieval_snapshot_written = token_stats.retrieval_snapshot_written;
        report.token_retrieval_transaction_fingerprint = token_stats.retrieval_transaction_fingerprint;
        report.token_retrieval_generation = token_stats.retrieval_generation;
    }

    if (use_clang && report.semantic.available) {
        if (replay_semantic) {
            report.semantic_detector_executed = false;
            for (const auto &contribution : replay->contributions) {
                if (!semantic_replay_kind(contribution.kind)) continue;
                contributions.push_back(contribution);
                ++report.detector_contributions_replayed;
            }
        } else if (partial_semantic) {
            replay_unaffected_family(*replay, semantic_affected_support, semantic_replay_kind,
                                     contributions, report);
            auto semantic = semantic_clone_clusters(report.semantic);
            append_affected_current(std::move(semantic), semantic_affected_fingerprints,
                                    frontier_paths, frontier_symbols, contributions, report);
        } else {
            const auto before = contributions.size();
            auto semantic = semantic_clone_clusters(report.semantic);
            contributions.insert(contributions.end(),
                                 std::make_move_iterator(semantic.begin()),
                                 std::make_move_iterator(semantic.end()));
            report.detector_contributions_executed += contributions.size() - before;
        }
    } else {
        report.semantic_detector_executed = false;
    }


    // Regression truth is computed from the raw strong-evidence contributions,
    // before advisory evidence fusion can enrich a finding with extra locations.
    // A token-only occurrence may help explain/rank a multi-signal responsibility,
    // but it does not inherit verified status merely by overlapping an exact/AST
    // finding.
    const std::size_t verified_clone_surface = duplicate_surface_lines(contributions);

    std::filesystem::path canonical_cache;
    if (options.persistent_cache) {
        const auto state_root = std::filesystem::is_regular_file(root) ? root.parent_path() : root;
        canonical_cache = state_root / ".dryc" / "cache" / "canonical-v7";
    }
    CanonicalMaintenanceStats canonical_stats;
    report.findings = options.canonical_reference_fusion
        ? canonicalize_findings_reference(std::move(contributions), canonical_stats)
        : canonicalize_findings(std::move(contributions), canonical_cache, canonical_stats);
    report.canonical_contributions = canonical_stats.contributions;
    report.canonical_components = canonical_stats.components;
    report.canonical_components_reused = canonical_stats.components_reused;
    report.canonical_components_rebuilt = canonical_stats.components_rebuilt;
    report.canonical_contributions_reused = canonical_stats.contributions_reused;
    report.canonical_contributions_rebuilt = canonical_stats.contributions_rebuilt;
    report.canonical_findings_reused = canonical_stats.findings_reused;
    report.canonical_findings_rebuilt = canonical_stats.findings_rebuilt;
    report.canonical_support_invalidations = canonical_stats.support_invalidations;
    report.canonical_snapshot_loaded = canonical_stats.snapshot_loaded;
    report.canonical_snapshot_written = canonical_stats.snapshot_written;
    report.canonical_transaction_fingerprint = canonical_stats.transaction_fingerprint;
    report.canonical_generation = canonical_stats.generation;
    report.detector_support = std::move(canonical_stats.support_records);

    if (progress) progress(ScanPhase::fingerprint, report.files.size(), report.files.size(), "fingerprints ready");
    if (progress) progress(ScanPhase::cluster, 0, report.findings.size(), "merging opportunities");

    std::sort(report.findings.begin(), report.findings.end(), [](const CloneCluster &a, const CloneCluster &b) {
        if (a.estimated_removable_lines != b.estimated_removable_lines) {
            return a.estimated_removable_lines > b.estimated_removable_lines;
        }
        if (a.confidence != b.confidence) return a.confidence > b.confidence;
        if (a.locations.size() != b.locations.size()) return a.locations.size() > b.locations.size();
        if (a.fingerprint != b.fingerprint) return a.fingerprint < b.fingerprint;
        if (a.kind != b.kind) return static_cast<int>(a.kind) < static_cast<int>(b.kind);
        if (a.concept_label != b.concept_label) return a.concept_label < b.concept_label;
        return a.preview < b.preview;
    });
    for (std::size_t i = 0; i < report.findings.size(); ++i) {
        report.findings[i].id = i + 1;
        report.findings[i].correspondence_key = correspondence_key(report.findings[i], root);
    }

    // Regression accounting and durable identity are computed from the complete
    // canonical finding set. `max_clusters` is a presentation budget only.
    for (const auto &finding : report.findings) {
        report.candidate_removable_lines += finding.estimated_removable_lines;
    }
    report.duplicate_surface_lines = verified_clone_surface;
    report.candidate_duplicate_lines = report.candidate_removable_lines;

    const std::size_t visible = std::min(options.max_clusters, report.findings.size());
    using FindingDifference = std::vector<CloneCluster>::difference_type;
    const auto visible_offset = static_cast<FindingDifference>(visible);
    report.clusters.assign(report.findings.begin(), report.findings.begin() + visible_offset);

    if (progress) progress(ScanPhase::cluster, report.findings.size(), report.findings.size(), "candidate graph ready");
    if (progress) progress(ScanPhase::rank, 0, report.findings.size(), "scoring reductions");
    // Analysis contract was established before detector execution so persisted
    // evidence can decide which detector families are safe to replay.
    if (progress) progress(ScanPhase::rank, report.findings.size(), report.findings.size(), "ranked");

    if (allow_oracle && options.verify_incremental) {
        ScanOptions clean_options = options;
        clean_options.persistent_cache = false;
        clean_options.verify_incremental = false;
        clean_options.canonical_reference_fusion = true;
        const auto clean = scan_tree_impl(root, clean_options, {}, false);
        const auto oracle = compare_finding_graphs(report, clean);
        report.incremental_oracle_checked = true;
        report.incremental_oracle_passed = oracle.equal;
        report.incremental_oracle_missing = oracle.missing.size();
        report.incremental_oracle_extra = oracle.extra.size();
        report.incremental_oracle_changed = oracle.changed.size();
        report.incremental_oracle_fingerprint = oracle.comparison_fingerprint;
        if (!oracle.equal && options.oracle_fail_closed) {
            throw IncrementalOracleError(
                "incremental oracle divergence: missing=" + std::to_string(oracle.missing.size()) +
                " extra=" + std::to_string(oracle.extra.size()) +
                " changed=" + std::to_string(oracle.changed.size()));
        }
    }
    report.peak_rss_bytes = process_peak_rss_bytes();
    return report;
}

ScanReport scan_tree(const std::filesystem::path &root,
                     const ScanOptions &options,
                     ProgressCallback progress) {
    return scan_tree_impl(root, options, std::move(progress), true);
}

} // namespace dryc
