#include "dryc/terminal.hpp"

#include "dryc/report.hpp"
#include "dryc/semantic.hpp"
#include "dryc/transaction.hpp"
#include "dryc/platform.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace dryc {
namespace {

std::string compact_number(std::size_t value) {
    std::ostringstream out;
    if (value >= 1'000'000) {
        out << std::fixed << std::setprecision(1)
            << static_cast<double>(value) / 1'000'000.0 << 'm';
    } else if (value >= 1'000) {
        out << std::fixed << std::setprecision(1)
            << static_cast<double>(value) / 1'000.0 << 'k';
    } else {
        out << value;
    }
    return out.str();
}

std::size_t terminal_width() { return console_width(100); }

const char *spinner_frame(std::size_t tick) {
    static constexpr const char *frames[] = {
        "⣾", "⣽", "⣻", "⢿", "⡿", "⣟", "⣯", "⣷"
    };
    return frames[tick % std::size(frames)];
}

std::string short_path(const std::filesystem::path &path) {
    const auto name = path.filename().string();
    return name.empty() ? path.string() : name;
}

std::size_t phase_index(ScanPhase phase) {
    return static_cast<std::size_t>(phase);
}

const char *phase_visual_name(ScanPhase phase) {
    switch (phase) {
        case ScanPhase::discover: return "source";
        case ScanPhase::read: return "load";
        case ScanPhase::parse: return "syntax";
        case ScanPhase::fingerprint: return "identity";
        case ScanPhase::cluster: return "clusters";
        case ScanPhase::rank: return "rank";
    }
    return "unknown";
}


std::string signed_number(long long value) {
    if (value > 0) return "+" + std::to_string(value);
    return std::to_string(value);
}

std::string sparkline(const std::vector<std::size_t> &values) {
    static constexpr const char *bars[] = {"▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"};
    if (values.empty()) return "";
    const auto [minimum, maximum] = std::minmax_element(values.begin(), values.end());
    const std::size_t span = *maximum - *minimum;
    std::string out;
    for (const auto value : values) {
        std::size_t index = 0;
        if (span != 0) {
            index = ((value - *minimum) * 7) / span;
        }
        out += bars[index];
    }
    return out;
}

std::string rank_anchor(std::size_t rank) {
    switch (rank) {
        case 1: return "①";
        case 2: return "②";
        case 3: return "③";
        default: return "•";
    }
}

std::string kind_badge(CloneKind kind) {
    switch (kind) {
        case CloneKind::exact: return "EXACT";
        case CloneKind::lexical_normalized: return "LEXICAL";
        case CloneKind::token_indexed: return "TOKENS";
        case CloneKind::ast_structural: return "AST";
        case CloneKind::clang_type2: return "TYPE-II";
        case CloneKind::knowledge_candidate: return "KNOWLEDGE";
    }
    return "?";
}

std::string clip_text(std::string_view text, std::size_t width) {
    if (text.size() <= width) return std::string(text);
    if (width <= 1) return std::string(width, '.');
    return std::string(text.substr(0, width - 1)) + "…";
}

std::string pad_right(std::string value, std::size_t width) {
    if (value.size() < width) value.append(width - value.size(), ' ');
    return value;
}

std::string repeat_glyph(std::string_view glyph, std::size_t count) {
    std::string out;
    out.reserve(glyph.size() * count);
    for (std::size_t i = 0; i < count; ++i) out += glyph;
    return out;
}

} // namespace

TerminalOptions detect_terminal_options() {
    prepare_console_output();
    TerminalOptions options;
    const bool tty = stdout_is_terminal();
    const char *term = std::getenv("TERM");
    options.color = tty && std::getenv("NO_COLOR") == nullptr;
    options.animate = tty;
    options.unicode = term == nullptr || std::string_view(term) != "dumb";
    options.hyperlinks = tty && options.unicode;
    return options;
}

Terminal::Terminal(TerminalOptions options)
    : options_(options),
      interactive_(stdout_is_terminal()),
      width_(options.width_override.value_or(terminal_width())),
      last_draw_(std::chrono::steady_clock::now()) {}

Terminal::~Terminal() {
    show_cursor();
}

bool Terminal::interactive() const { return interactive_; }
std::size_t Terminal::width() const { return width_; }

std::string Terminal::paint(std::string_view text,
                            int r, int g, int b,
                            bool bold, bool dim) const {
    if (!options_.color) return std::string(text);
    std::ostringstream out;
    out << "\033[";
    if (bold) out << "1;";
    if (dim) out << "2;";
    out << "38;2;" << r << ';' << g << ';' << b << 'm'
        << text << "\033[0m";
    return out.str();
}

std::string Terminal::muted(std::string_view text) const {
    return paint(text, 126, 134, 154);
}

std::string Terminal::faint(std::string_view text) const {
    return paint(text, 91, 99, 119, false, true);
}

std::string Terminal::success(std::string_view text) const {
    return paint(text, 99, 230, 172, true);
}

std::string Terminal::accent(std::string_view text) const {
    return paint(text, 183, 148, 255, true);
}

std::string Terminal::cyan(std::string_view text) const {
    return paint(text, 104, 211, 255, true);
}

std::string Terminal::amber(std::string_view text) const {
    return paint(text, 247, 200, 115, true);
}

std::string Terminal::danger(std::string_view text) const {
    return paint(text, 255, 112, 150, true);
}

std::string Terminal::progress_bar(double fraction, std::size_t cells) const {
    fraction = std::clamp(fraction, 0.0, 1.0);
    const auto filled = static_cast<std::size_t>(fraction * static_cast<double>(cells));
    std::string out;
    for (std::size_t i = 0; i < cells; ++i) out += i < filled ? "━" : "─";
    return out;
}

std::string Terminal::compression_bar(double fraction, std::size_t cells) const {
    fraction = std::clamp(fraction, 0.0, 1.0);
    const auto filled = static_cast<std::size_t>(fraction * static_cast<double>(cells));
    std::string out;
    for (std::size_t i = 0; i < cells; ++i) out += i < filled ? "█" : "░";
    return out;
}

std::string Terminal::location_link(const CloneLocation &location,
                                    std::string_view label) const {
    if (!options_.hyperlinks) return std::string(label);
    std::error_code ec;
    auto absolute = std::filesystem::absolute(location.path, ec);
    if (ec) absolute = location.path;
    std::ostringstream out;
    out << "\033]8;;file://" << absolute.string() << "#L" << location.line_begin
        << "\033\\" << label << "\033]8;;\033\\";
    return out.str();
}

void Terminal::hide_cursor() {
    if (interactive_ && !cursor_hidden_) {
        std::cout << "\033[?25l";
        cursor_hidden_ = true;
    }
}

void Terminal::show_cursor() {
    if (cursor_hidden_) {
        std::cout << "\033[?25h";
        std::cout.flush();
        cursor_hidden_ = false;
    }
}

void Terminal::erase_live_scene() {
    if (interactive_ && live_lines_ != 0) {
        std::cout << "\033[u\033[J";
    }
}

void Terminal::begin_scan(const std::filesystem::path &root) {
    root_ = root;
    std::cout << '\n' << accent("dryc") << faint("  /  semantic source compression") << '\n';
    std::cout << paint(short_path(root), 232, 234, 242, true)
              << faint("  ·  observing the codebase, not changing it") << "\n\n";

    if (interactive_) {
        hide_cursor();
        std::cout << "\033[s";
        live_lines_ = 1;
        render_live_scene();
    }
}

void Terminal::progress(ScanPhase phase,
                        std::size_t current,
                        std::size_t total,
                        std::string_view detail) {
    auto &state = phases_[phase_index(phase)];
    state.current = current;
    state.total = total;
    state.detail = std::string(detail);
    state.touched = true;

    if (!interactive_) {
        if (total > 0 && current >= total) {
            std::cout << success("●") << ' ' << std::left << std::setw(11)
                      << phase_visual_name(phase) << faint("  ") << detail << '\n';
        }
        return;
    }

    const auto now = std::chrono::steady_clock::now();
    if (options_.animate && total > 0 && current < total &&
        now - last_draw_ < std::chrono::milliseconds(35)) {
        return;
    }
    last_draw_ = now;
    ++spinner_tick_;
    render_live_scene();
}

void Terminal::render_live_scene() {
    if (!interactive_) return;
    erase_live_scene();

    std::size_t active = 0;
    for (std::size_t i = 0; i < phases_.size(); ++i) {
        if (phases_[i].touched) active = i;
    }

    std::cout << faint("  ");
    for (std::size_t i = 0; i < phases_.size(); ++i) {
        const auto phase = static_cast<ScanPhase>(i);
        const auto &state = phases_[i];
        const bool done = state.touched && state.total > 0 && state.current >= state.total;
        const bool running = state.touched && i == active && !done;
        const char *glyph = done ? "●" : (running ? spinner_frame(spinner_tick_) : "○");
        const std::string node = std::string(glyph) + " " + phase_visual_name(phase);
        if (done) std::cout << success(node);
        else if (running) std::cout << accent(node);
        else std::cout << faint(node);
        if (i + 1 != phases_.size()) std::cout << faint(" ━━ ");
    }
    std::cout << '\n';

    const auto &state = phases_[active];
    std::cout << faint("  ╰─ ");
    if (state.touched && !state.detail.empty()) {
        std::cout << muted(state.detail);
        if (state.total > 0) {
            const double fraction = static_cast<double>(state.current) /
                                    static_cast<double>(state.total);
            std::cout << faint("  ") << cyan(progress_bar(fraction, 18));
        }
    } else {
        std::cout << faint("preparing analysis");
    }
    std::cout << '\n';
    std::cout.flush();
    live_lines_ = 2;
}

void Terminal::render_source_map(const ScanReport &report) const {
    if (report.files.empty()) return;

    struct Bin {
        std::size_t density{};
        std::size_t top_rank{};
    };

    std::vector<const SourceFile *> files;
    files.reserve(report.files.size());
    for (const auto &file : report.files) files.push_back(&file);
    std::sort(files.begin(), files.end(), [](const SourceFile *a, const SourceFile *b) {
        return a->lines > b->lines;
    });
    if (files.size() > 8) files.resize(8);

    const std::size_t track_width = std::clamp<std::size_t>(width_ > 60 ? width_ - 38 : 28, 28, 72);
    std::cout << faint("source topology") << '\n';

    for (const auto *file : files) {
        std::vector<Bin> bins(track_width);
        for (const auto &cluster : report.findings) {
            for (const auto &location : cluster.locations) {
                std::error_code ec;
                const bool same = std::filesystem::equivalent(file->path, location.path, ec);
                if (ec || !same || file->lines == 0) continue;
                const double ratio = std::clamp(
                    static_cast<double>(location.line_begin) / static_cast<double>(file->lines),
                    0.0, 1.0);
                const std::size_t pos = std::min(
                    track_width - 1,
                    static_cast<std::size_t>(ratio * static_cast<double>(track_width - 1)));
                ++bins[pos].density;
            }
        }

        // An anchor identifies a ranked object, not every occurrence of that
        // object.  Draw each top candidate exactly once at its primary location;
        // the density track still carries the pressure of every occurrence.
        for (std::size_t rank = 1; rank <= std::min<std::size_t>(3, report.clusters.size()); ++rank) {
            const auto &cluster = report.clusters[rank - 1];
            if (cluster.locations.empty() || file->lines == 0) continue;
            const auto &location = cluster.locations.front();
            std::error_code ec;
            const bool same = std::filesystem::equivalent(file->path, location.path, ec);
            if (ec || !same) continue;
            const double ratio = std::clamp(
                static_cast<double>(location.line_begin) / static_cast<double>(file->lines),
                0.0, 1.0);
            std::size_t pos = std::min(
                track_width - 1,
                static_cast<std::size_t>(ratio * static_cast<double>(track_width - 1)));
            if (bins[pos].top_rank != 0) {
                for (std::size_t radius = 1; radius < track_width; ++radius) {
                    const bool can_right = pos + radius < track_width;
                    const bool can_left = radius <= pos;
                    if (can_right && bins[pos + radius].top_rank == 0) {
                        pos += radius;
                        break;
                    }
                    if (can_left && bins[pos - radius].top_rank == 0) {
                        pos -= radius;
                        break;
                    }
                }
            }
            bins[pos].top_rank = rank;
        }

        std::ostringstream label;
        label << std::left << std::setw(18) << short_path(file->path)
              << std::right << std::setw(7) << compact_number(file->lines);
        std::cout << "  " << paint(label.str(), 207, 211, 224) << faint("  ");

        for (const auto &bin : bins) {
            if (bin.top_rank != 0) {
                std::cout << accent(rank_anchor(bin.top_rank));
            } else if (bin.density >= 6) {
                std::cout << cyan("█");
            } else if (bin.density >= 4) {
                std::cout << cyan("▆");
            } else if (bin.density >= 2) {
                std::cout << paint("▄", 105, 175, 215);
            } else if (bin.density == 1) {
                std::cout << muted("▂");
            } else {
                std::cout << faint("·");
            }
        }
        std::cout << '\n';
    }

    std::cout << faint("  density  ") << muted("▂") << faint(" low  ")
              << paint("▄", 105, 175, 215) << faint(" medium  ")
              << cyan("█") << faint(" high     anchors  ")
              << accent("① ② ③") << "\n\n";
}

void Terminal::render_cluster_row(const CloneCluster &cluster, std::size_t rank) const {
    std::ostringstream number;
    number << std::setw(2) << std::setfill('0') << rank;
    std::ostringstream confidence;
    confidence << std::setw(3) << static_cast<int>(cluster.confidence * 100.0) << '%';

    const std::string badge = kind_badge(cluster.kind);
    std::cout << accent(number.str()) << "  "
              << ((cluster.kind == CloneKind::ast_structural || cluster.kind == CloneKind::clang_type2) ? cyan(badge) : amber(badge))
              << faint("  ") << muted(cluster.concept_label)
              << "\n";

    const std::size_t shown = std::min<std::size_t>(cluster.locations.size(), 3);
    for (std::size_t i = 0; i < shown; ++i) {
        const auto &loc = cluster.locations[i];
        std::ostringstream where;
        where << short_path(loc.path) << ':' << loc.line_begin << "–" << loc.line_end;
        const std::string branch = i + 1 == shown ? "╰────────" : "├────────";
        std::cout << faint("    ") << location_link(loc, paint(where.str(), 196, 201, 216))
                  << faint("  " + branch);
        if (i + 1 == shown) {
            std::cout << " " << danger("−" + std::to_string(cluster.estimated_removable_lines) + " LOC")
                      << faint("  ") << paint(confidence.str(), 224, 227, 235, true);
        }
        std::cout << '\n';
    }
    if (cluster.locations.size() > shown) {
        std::cout << faint("    + " + std::to_string(cluster.locations.size() - shown) + " more occurrences") << '\n';
    }
    std::cout << '\n';
}

void Terminal::finish_scan(const ScanReport &report,
                           const RunDelta &delta,
                           const RunHistory &history) {
    erase_live_scene();
    show_cursor();

    std::size_t exact = 0;
    std::size_t indexed = 0;
    std::size_t ast = 0;
    std::size_t knowledge = 0;
    for (const auto &cluster : report.findings) {
        if (cluster.kind == CloneKind::exact) ++exact;
        else if (cluster.kind == CloneKind::token_indexed || cluster.kind == CloneKind::lexical_normalized) ++indexed;
        else if (cluster.kind == CloneKind::ast_structural || cluster.kind == CloneKind::clang_type2) ++ast;
        else if (cluster.kind == CloneKind::knowledge_candidate) ++knowledge;
    }

    const double surface = report.total_lines == 0 ? 0.0 :
        static_cast<double>(report.duplicate_surface_lines) /
        static_cast<double>(report.total_lines);

    std::cout << success("● scan complete") << faint("  /  ")
              << paint(backend_name(report.semantic.backend), 222, 225, 235, true);
    if (!report.semantic.compilation_database.empty()) {
        std::cout << faint("  ·  compile_commands.json");
    }
    std::cout << "\n\n";

    const std::size_t mass_width = std::clamp<std::size_t>(width_ > 34 ? width_ - 28 : 36, 36, 74);
    const std::size_t duplicate_cells = std::min<std::size_t>(
        mass_width,
        static_cast<std::size_t>(surface * static_cast<double>(mass_width)));

    std::cout << faint("source mass") << '\n';
    std::cout << "  ";
    for (std::size_t i = 0; i < mass_width; ++i) std::cout << paint("━", 72, 83, 108);
    std::cout << "  " << paint(compact_number(report.total_lines) + " LOC", 238, 240, 247, true) << '\n';
    std::cout << "  ";
    for (std::size_t i = 0; i < mass_width; ++i) {
        std::cout << (i < duplicate_cells ? accent("█") : faint("·"));
    }
    std::cout << "  " << danger(compact_number(report.duplicate_surface_lines) + " clone surface")
              << faint("  ·  " + std::to_string(static_cast<int>(surface * 100.0)) + "%")
              << faint("  ·  ") << success("−" + compact_number(report.candidate_removable_lines) + " potential") << '\n';
    std::cout << faint("  " + std::to_string(report.files.size()) + " files  ·  ")
              << accent(std::to_string(report.findings.size()) + " opportunities")
              << faint("  ·  ") << amber(std::to_string(exact) + " exact")
              << faint("  ·  ") << cyan(std::to_string(indexed) + " indexed")
              << faint("  ·  ") << cyan(std::to_string(ast) + " AST")
              << faint("  ·  ") << accent(std::to_string(knowledge) + " knowledge") << '\n';
    if (report.token_cache_hits + report.token_cache_misses > 0) {
        std::cout << faint("  memory  ")
                  << success(std::to_string(report.token_cache_hits) + " reused")
                  << faint("  ·  ")
                  << (report.token_cache_misses > 0
                      ? amber(std::to_string(report.token_cache_misses) + " rebuilt")
                      : muted("0 rebuilt"))
                  << faint("  ·  content-addressed token shards") << '\n';
    }
    if (report.token_retrieval_snapshot_loaded || report.token_retrieval_snapshot_written ||
        report.token_retrieval_candidates_total > 0) {
        std::cout << faint("  retrieve ")
                  << success(std::to_string(report.token_retrieval_files_reused) + " files retained")
                  << faint("  ·  ")
                  << (report.token_retrieval_files_rebuilt > 0
                      ? amber(std::to_string(report.token_retrieval_files_rebuilt) + " rebuilt")
                      : muted("0 rebuilt"))
                  << faint("  ·  candidates ")
                  << success(std::to_string(report.token_retrieval_candidates_reused) + " retained")
                  << faint(" / ")
                  << (report.token_retrieval_candidates_rebuilt > 0
                      ? amber(std::to_string(report.token_retrieval_candidates_rebuilt) + " rebuilt")
                      : muted("0 rebuilt")) << '\n';
    }
    if (report.canonical_components > 0) {
        std::cout << faint("  fusion  ")
                  << success(std::to_string(report.canonical_components_reused) + " components retained")
                  << faint("  ·  ")
                  << (report.canonical_components_rebuilt > 0
                      ? amber(std::to_string(report.canonical_components_rebuilt) + " rebuilt")
                      : muted("0 rebuilt"))
                  << faint("  ·  ")
                  << muted(std::to_string(report.canonical_contributions) + " support contributions") << '\n';
    }
    std::cout << '\n';

    render_trajectory(history, delta);
    render_source_map(report);

    if (report.clusters.empty()) {
        std::cout << muted("No high-confidence duplicate regions surfaced in this pass.") << "\n\n";
        return;
    }

    std::cout << faint("ranked reduction graph") << "\n\n";
    const std::size_t shown = std::min<std::size_t>(report.clusters.size(), 5);
    for (std::size_t i = 0; i < shown; ++i) render_cluster_row(report.clusters[i], i + 1);

    if (report.findings.size() > shown) {
        std::cout << faint("… " + std::to_string(report.findings.size() - shown) + " more candidates") << '\n';
    }
    std::cout << faint("inspect a target  ") << cyan("dryc inspect 1 " + report.root.string()) << "\n\n";
}

void Terminal::render_trajectory(const RunHistory &history, const RunDelta &delta) const {
    if (!delta.available && history.runs.size() < 2) return;

    std::vector<std::size_t> loc;
    std::vector<std::size_t> duplicate;
    for (const auto &run : history.runs) {
        loc.push_back(run.lines);
        duplicate.push_back(run.duplicate_surface_lines);
    }

    std::cout << faint("trajectory") << '\n';
    if (!loc.empty()) {
        std::cout << "  " << faint("source       ") << cyan(sparkline(loc))
                  << faint("  " + std::to_string(loc.front()) + " → " + std::to_string(loc.back()) + " LOC") << '\n';
        std::cout << "  " << faint("duplication  ") << accent(sparkline(duplicate))
                  << faint("  " + std::to_string(duplicate.front()) + " → " +
                           std::to_string(duplicate.back()) + " clone-surface LOC") << '\n';
    }

    if (delta.available) {
        const std::string loc_delta = signed_number(delta.lines) + " LOC";
        const std::string dup_delta = signed_number(delta.duplicate_surface_lines) + " clone-surface LOC";
        std::cout << "  " << faint("last run     ")
                  << (delta.lines > 0 ? danger(loc_delta) : delta.lines < 0 ? success(loc_delta) : muted(loc_delta))
                  << faint("  ·  ")
                  << (delta.duplicate_surface_lines > 0 ? danger(dup_delta)
                      : delta.duplicate_surface_lines < 0 ? success(dup_delta) : muted(dup_delta))
                  << '\n';
        if (delta.regressed()) {
            std::cout << "  " << danger("▲ compression regressed")
                      << faint("  —  explain the growth or remove it before claiming improvement") << '\n';
        } else if (delta.lines < 0 || delta.duplicate_surface_lines < 0) {
            std::cout << "  " << success("◆ codebase compressed")
                      << faint("  —  the direction is correct") << '\n';
        }
    }
    std::cout << '\n';
}

void Terminal::show_guard(const GuardResult &result) const {
    std::cout << '\n' << accent("dryc") << faint("  /  guard") << "\n\n";
    if (!result.has_reference) {
        std::cout << amber("○ no reference state")
                  << faint("  —  run dryc baseline --accept after reviewing a known-good state") << "\n\n";
        return;
    }

    if (result.passed) {
        std::cout << success("◆ COMPRESSION CONTRACT HOLDS") << "\n";
    } else {
        std::cout << danger("◆ REGRESSION DETECTED") << "\n";
    }
    std::cout << faint(result.used_baseline ? "against accepted baseline  " : "against last run  ")
              << muted(result.reference.run_id) << "\n\n";

    const auto &d = result.delta;
    const std::string loc = signed_number(d.lines) + " LOC";
    const std::string dup = signed_number(d.duplicate_surface_lines) + " clone-surface LOC";
    std::cout << faint("source       ") << (d.lines > 0 ? danger(loc) : d.lines < 0 ? success(loc) : muted(loc)) << '\n';
    std::cout << faint("clone surface") << faint("  ") << (d.duplicate_surface_lines > 0 ? danger(dup)
              : d.duplicate_surface_lines < 0 ? success(dup) : muted(dup)) << '\n';
    std::cout << faint("candidates   ")
              << success("−" + std::to_string(d.absent_candidates) + " absent")
              << faint("  ·  ") << danger("+" + std::to_string(d.new_candidates) + " new")
              << faint("  ·  ") << amber(std::to_string(d.updated_candidates) + " updated")
              << faint("  ·  ") << muted(std::to_string(d.unchanged_candidates) + " stable") << '\n';
    std::cout << faint("analysis     ")
              << (d.analysis_compatible ? success("● compatible") : danger("● identity changed"))
              << faint("  ·  baseline ledger  ")
              << (result.baseline_integrity_ok ? success("● intact") : danger("● mismatch"))
              << "\n\n";

    if (!result.passed) {
        for (const auto &violation : result.violations) {
            std::cout << danger("  ├─ " + violation) << '\n';
        }
        std::cout << "\n" << paint("The patch moved the codebase in the wrong direction.", 238, 240, 247, true) << '\n'
                  << faint("Do not rationalize it silently: remove the regression or explain why growth is required.") << "\n\n";
    }
}

void Terminal::show_baseline(const RunSnapshot &snapshot) const {
    std::cout << '\n' << accent("dryc") << faint("  /  baseline") << "\n\n";
    std::cout << success("◆ accepted") << faint("  ") << muted(snapshot.run_id) << '\n';
    std::cout << paint(std::to_string(snapshot.lines) + " LOC", 238, 240, 247, true)
              << faint("  ·  ") << accent(std::to_string(snapshot.duplicate_surface_lines) + " clone-surface LOC")
              << faint("  ·  ") << success("−" + std::to_string(snapshot.candidate_removable_lines) + " potential")
              << faint("  ·  ") << muted(std::to_string(snapshot.clusters) + " candidates") << '\n';
    std::cout << faint("tree        ") << muted(snapshot.source_tree_fingerprint)
              << faint("  ·  analysis  ") << muted(snapshot.analysis_fingerprint) << "\n\n";
    std::cout << faint("Future dryc guard runs will measure against this state. Baseline changes require explicit acceptance.") << "\n\n";
}

void Terminal::show_agent_brief(const AgentBrief &brief) const {
    std::cout << '\n' << accent("dryc") << faint("  /  agent brief") << "\n\n";
    if (brief.regression_active) {
        std::cout << danger("▲ regression is already active")
                  << faint("  —  this task must not make it worse") << "\n\n";
    }
    std::cout << cyan("◆ mission  ") << paint("compress exactly one responsibility", 238, 240, 247, true) << '\n';
    std::cout << faint("target     ") << accent("#" + std::to_string(brief.target.id))
              << faint("  ·  ") << muted(brief.target.concept_label)
              << faint("  ·  ") << danger("−" + std::to_string(brief.target.estimated_removable_lines) + " LOC potential") << '\n';
    if (!brief.accepted_baseline_run_id.empty()) {
        std::cout << faint("baseline   ") << muted(brief.accepted_baseline_run_id)
                  << faint("  ·  immutable to agent") << '\n';
    }
    std::cout << faint("analysis   ") << muted(brief.analysis_fingerprint) << "\n\n";

    std::cout << faint("allowed surface") << '\n';
    for (const auto &path : brief.allowed_files) std::cout << "  " << cyan("•") << ' ' << muted(path.string()) << '\n';
    std::cout << '\n' << faint("execution contract") << '\n';
    for (std::size_t i = 0; i < brief.steps.size(); ++i) {
        std::cout << "  " << accent(std::to_string(i + 1)) << faint("  ") << brief.steps[i] << '\n';
    }
    std::cout << '\n' << danger("stop if") << '\n';
    for (const auto &condition : brief.stop_conditions) {
        std::cout << "  " << faint("╰─ ") << muted(condition) << '\n';
    }
    std::cout << '\n' << faint("machine contract  ") << cyan("dryc brief " + std::to_string(brief.target.id) + " " + brief.root.string() + " --json") << "\n\n";
}

void Terminal::show_cluster(const CloneCluster &cluster) const {
    std::cout << '\n' << accent("dryc") << faint("  /  inspect ")
              << paint(std::to_string(cluster.id), 232, 234, 242, true) << "\n\n";
    std::cout << cyan("◆") << "  " << paint(cluster.concept_label, 232, 234, 242, true)
              << faint("  ·  ") << amber(kind_badge(cluster.kind)) << '\n';
    std::cout << danger("−" + std::to_string(cluster.estimated_removable_lines) + " LOC")
              << faint(" potential  ·  confidence ")
              << paint(std::to_string(static_cast<int>(cluster.confidence * 100.0)) + "%",
                       232, 234, 242, true) << "\n\n";

    for (std::size_t i = 0; i < cluster.locations.size(); ++i) {
        const auto &loc = cluster.locations[i];
        std::ostringstream where;
        where << loc.path.string() << ':' << loc.line_begin << "–" << loc.line_end;
        const std::string edge = i + 1 == cluster.locations.size() ? "╰─" : "├─";
        std::cout << faint(edge + " ") << location_link(loc, paint(where.str(), 202, 207, 221)) << '\n';
    }
    if (!cluster.signals.empty()) {
        std::cout << "\n" << faint("evidence     ");
        for (std::size_t i = 0; i < cluster.signals.size(); ++i) {
            if (i) std::cout << faint(" · ");
            std::cout << success(cluster.signals[i]);
        }
        std::cout << '\n';
    }
    if (!cluster.risk_flags.empty()) {
        std::cout << faint("risk         ");
        for (std::size_t i = 0; i < cluster.risk_flags.size(); ++i) {
            if (i) std::cout << faint(" · ");
            std::cout << amber(cluster.risk_flags[i]);
        }
        std::cout << '\n';
    }
    if (!cluster.preview.empty()) {
        std::cout << "\n" << faint("source hint  ") << muted(cluster.preview) << '\n';
    }
    std::cout << '\n';
}


void Terminal::show_inspection(const FindingInspection &inspection) const {
    const auto &finding = inspection.finding;
    std::cout << '\n' << accent("dryc") << faint("  /  inspect ")
              << paint(std::to_string(finding.id), 232, 234, 242, true) << "\n\n";

    std::cout << cyan("◆") << "  " << paint(finding.concept_label, 232, 234, 242, true)
              << faint("  ·  ") << amber(kind_badge(finding.kind))
              << faint("  ·  ")
              << paint(std::to_string(static_cast<int>(finding.confidence * 100.0)) + "%",
                       232, 234, 242, true)
              << faint(" confidence") << '\n';
    std::cout << danger("−" + std::to_string(finding.estimated_removable_lines) + " LOC")
              << faint(" potential  ·  ")
              << muted(std::to_string(finding.locations.size()) + " occurrences") << '\n';

    if (!finding.evidence_kinds.empty()) {
        std::cout << faint("evidence   ");
        for (std::size_t i = 0; i < finding.evidence_kinds.size(); ++i) {
            if (i) std::cout << faint(" + ");
            std::cout << success(kind_badge(finding.evidence_kinds[i]));
        }
        std::cout << '\n';
    }
    std::cout << faint("identity   ") << muted(finding.fingerprint)
              << faint("  ↔  ") << muted(finding.correspondence_key) << "\n\n";

    const auto render_header = [&](const SourceFragment &fragment, std::size_t width) {
        std::ostringstream where;
        where << short_path(fragment.location.path) << ':'
              << fragment.location.line_begin << "–" << fragment.location.line_end;
        return pad_right(clip_text(where.str(), width), width);
    };

    if (inspection.fragments.size() >= 2 && width_ >= 112) {
        const std::size_t gutter = 5;
        const std::size_t column = (width_ - gutter - 4) / 2;
        const auto &left = inspection.fragments[0];
        const auto &right = inspection.fragments[1];
        std::cout << paint(render_header(left, column), 202, 207, 221, true)
                  << faint("  ║  ")
                  << paint(render_header(right, column), 202, 207, 221, true) << '\n';
        std::cout << faint(repeat_glyph("─", column)) << faint("──╫──")
                  << faint(repeat_glyph("─", column)) << '\n';

        const std::size_t rows = std::max(left.lines.size(), right.lines.size());
        const std::size_t text_width = column > 8 ? column - 8 : 1;
        for (std::size_t i = 0; i < rows; ++i) {
            auto render_line = [&](const SourceFragment &fragment) {
                if (i >= fragment.lines.size()) return std::string(column, ' ');
                const auto &line = fragment.lines[i];
                std::ostringstream raw;
                raw << (line.inside_finding ? "│ " : "· ")
                    << std::setw(4) << line.number << "  "
                    << clip_text(line.text, text_width);
                return pad_right(raw.str(), column);
            };
            const std::string left_line = render_line(left);
            const std::string right_line = render_line(right);
            const bool left_inside = i < left.lines.size() && left.lines[i].inside_finding;
            const bool right_inside = i < right.lines.size() && right.lines[i].inside_finding;
            std::cout << (left_inside ? paint(left_line, 224, 227, 238) : faint(left_line))
                      << faint("  ║  ")
                      << (right_inside ? paint(right_line, 224, 227, 238) : faint(right_line))
                      << '\n';
        }
    } else {
        for (std::size_t index = 0; index < inspection.fragments.size() && index < 2; ++index) {
            const auto &fragment = inspection.fragments[index];
            std::ostringstream where;
            where << fragment.location.path.string() << ':'
                  << fragment.location.line_begin << "–" << fragment.location.line_end;
            std::cout << location_link(fragment.location,
                    paint(where.str(), 202, 207, 221, true)) << '\n';
            for (const auto &line : fragment.lines) {
                std::ostringstream raw;
                raw << (line.inside_finding ? "  │ " : "  · ")
                    << std::setw(4) << line.number << "  "
                    << clip_text(line.text, width_ > 14 ? width_ - 14 : 40);
                std::cout << (line.inside_finding ? paint(raw.str(), 224, 227, 238) : faint(raw.str()))
                          << '\n';
            }
            std::cout << '\n';
        }
    }

    if (inspection.fragments.size() > 2) {
        std::cout << faint("additional occurrences") << '\n';
        for (std::size_t i = 2; i < inspection.fragments.size(); ++i) {
            const auto &fragment = inspection.fragments[i];
            std::ostringstream where;
            where << fragment.location.path.string() << ':'
                  << fragment.location.line_begin << "–" << fragment.location.line_end;
            std::cout << faint("  ╰─ ")
                      << location_link(fragment.location, muted(where.str())) << '\n';
        }
    }
    if (!finding.risk_flags.empty()) {
        std::cout << "\n" << faint("risk       ");
        for (std::size_t i = 0; i < finding.risk_flags.size(); ++i) {
            if (i) std::cout << faint(" · ");
            std::cout << amber(finding.risk_flags[i]);
        }
        std::cout << '\n';
    }
    std::cout << '\n';
}

void Terminal::show_project_memory(const ProjectMemoryStatus &status) const {
    std::cout << '\n' << accent("dryc") << faint("  /  project memory") << "\n\n";
    std::cout << cyan("◆") << "  " << paint(short_path(status.root), 232, 234, 242, true) << '\n';
    if (!status.baseline_run_id.empty()) {
        std::cout << faint("baseline   ") << success(status.baseline_run_id)
                  << faint("  ·  generation ") << muted(std::to_string(status.baseline_generation)) << '\n';
    } else {
        std::cout << faint("baseline   ") << amber("not accepted yet") << '\n';
    }
    std::cout << faint("latest     ")
              << (status.latest_run_id.empty() ? muted("none") : muted(status.latest_run_id)) << "\n\n";

    const std::size_t cache_kib = status.token_cache_bytes / 1024;
    std::cout << faint("persistent intelligence") << '\n';
    std::cout << "  " << success("●") << " " << paint("token shards", 232, 234, 242, true)
              << faint("      ") << cyan(std::to_string(status.token_shards))
              << faint("  ·  ") << muted(std::to_string(cache_kib) + " KiB") << '\n';
    const std::size_t anchor_kib = status.anchor_cache_bytes / 1024;
    std::cout << "  " << success("●") << " " << paint("anchor shards", 232, 234, 242, true)
              << faint("     ") << cyan(std::to_string(status.anchor_shards))
              << faint("  ·  ") << muted(std::to_string(anchor_kib) + " KiB") << '\n';
    std::cout << "  " << (status.retrieval_generation_available ? success("●") : faint("○")) << " "
              << paint("retrieval generation", 232, 234, 242, true) << faint("  ")
              << (status.retrieval_generation_available
                  ? success(std::to_string(status.retrieval_generation_bytes / 1024) + " KiB")
                  : muted("none")) << '\n';
    const std::size_t semantic_kib = status.semantic_cache_bytes / 1024;
    std::cout << "  " << success("●") << " " << paint("semantic shards", 232, 234, 242, true)
              << faint("   ") << cyan(std::to_string(status.semantic_shards))
              << faint("  ·  ") << muted(std::to_string(semantic_kib) + " KiB") << '\n';
    std::cout << "  " << success("●") << " " << paint("finding journals", 232, 234, 242, true)
              << faint("  ") << accent(std::to_string(status.finding_journals)) << '\n';
    std::cout << "  " << success("●") << " " << paint("run snapshots", 232, 234, 242, true)
              << faint("      ") << muted(std::to_string(status.run_files)) << '\n';
    std::cout << "  " << success("●") << " " << paint("evidence files", 232, 234, 242, true)
              << faint("      ") << muted(std::to_string(status.evidence_files)) << '\n';
    std::cout << "  " << (status.project_graph_available ? (status.project_graph_fresh ? success("●") : amber("◆")) : faint("○"))
              << " " << paint("project graph", 232, 234, 242, true) << faint("       ")
              << (status.project_graph_available ? (status.project_graph_fresh ? success("fresh") : amber("stale")) : muted("none")) << '\n';
    std::cout << "  " << (status.canonical_generations > 0 ? success("●") : faint("○")) << " "
              << paint("canonical generations", 232, 234, 242, true) << faint(" ")
              << muted(std::to_string(status.canonical_generations)) << '\n';
    std::cout << "  " << (status.graph_generations > 0 ? success("●") : faint("○")) << " "
              << paint("graph generations", 232, 234, 242, true) << faint("     ")
              << muted(std::to_string(status.graph_generations)) << '\n';
    std::cout << "  " << (status.project_transactions > 0 ? success("●") : faint("○")) << " "
              << paint("project transactions", 232, 234, 242, true) << faint("    ")
              << muted(std::to_string(status.project_transactions)) << '\n';
    std::cout << "  " << (status.intelligence_manifests > 0 ? success("●") : faint("○")) << " "
              << paint("transaction manifests", 232, 234, 242, true) << faint("   ")
              << muted(std::to_string(status.intelligence_manifests));
    if (!status.current_transaction_id.empty()) {
        const auto visible = status.current_transaction_id.substr(0, std::min<std::size_t>(12, status.current_transaction_id.size()));
        std::cout << faint("  ·  current ") << accent(visible);
    }
    std::cout << '\n';
    std::cout << "  " << (status.active_mission_id.empty() ? faint("○") : accent("◆")) << " "
              << paint("mission", 232, 234, 242, true) << faint("             ")
              << (status.active_mission_id.empty() ? muted("none") : accent(status.active_mission_id)) << "\n\n";

    std::cout << faint("This state is reusable project memory; deleting .dryc/cache only affects speed,") << '\n'
              << faint("while baselines, runs, finding journals, and evidence carry history.") << "\n\n";
}

void Terminal::show_project_graph(const ProjectGraphStatus &status) const {
    std::cout << '\n' << accent("dryc") << faint("  /  persistent project graph") << "\n\n";
    if (!status.available) {
        std::cout << amber("○ no persisted graph yet") << '\n'
                  << faint("Run `dryc scan` with recording enabled to materialize project intelligence.")
                  << "\n\n";
        return;
    }
    const auto &graph = status.graph;
    std::cout << (status.fresh ? success("◆ fresh") : danger("◆ stale"))
              << faint("  ·  ") << muted(graph.backend)
              << faint("  ·  ") << muted(graph.source_tree_fingerprint.substr(0, std::min<std::size_t>(12, graph.source_tree_fingerprint.size())))
              << "\n\n";

    std::cout << faint("topology") << '\n';
    std::cout << "  " << cyan(std::to_string(graph.source_files.size())) << faint(" source files")
              << faint("  ──▶  ") << cyan(std::to_string(graph.functions.size())) << faint(" functions")
              << faint("  ──▶  ") << accent(std::to_string(graph.findings.size())) << faint(" findings") << '\n';
    std::cout << "  " << muted(std::to_string(graph.dependency_edges.size())) << faint(" dependency edges")
              << faint("  ·  ") << muted(std::to_string(graph.call_edges.size())) << faint(" call edges") << "\n\n";

    std::cout << faint("reverse indexes") << '\n';
    std::cout << "  " << success("●") << " dependency targets  " << cyan(std::to_string(status.reverse_dependency_nodes)) << '\n'
              << "  " << success("●") << " callable targets    " << cyan(std::to_string(status.reverse_call_nodes)) << '\n'
              << "  " << success("●") << " finding files       " << cyan(std::to_string(status.finding_file_nodes)) << '\n'
              << "  " << success("●") << " support files       " << cyan(std::to_string(status.support_file_nodes)) << "\n\n";
    if (!status.transaction_id.empty()) {
        const auto tx = status.transaction_id.substr(0, std::min<std::size_t>(12, status.transaction_id.size()));
        std::cout << faint("transaction") << '\n'
                  << "  " << accent(tx)
                  << faint("  ·  retrieval ") << muted(status.retrieval_generation)
                  << faint("  ·  canonical ") << muted(status.canonical_generation)
                  << faint("  ·  graph ") << muted(status.graph_generation) << "\n\n";
    }

    if (!status.fresh) {
        std::cout << danger("graph is stale") << faint("  ·  run `dryc scan` before trusting impact from memory") << "\n\n";
    } else {
        std::cout << faint("The graph is reusable project memory; `dryc impact --memory` can query it without reparsing.") << "\n\n";
    }
}

void Terminal::show_finding_history(
    const CloneCluster &finding,
    const std::vector<FindingHistoryEntry> &history) const {
    std::cout << '\n' << accent("dryc") << faint("  /  trace ")
              << paint(std::to_string(finding.id), 232, 234, 242, true) << "\n\n";
    std::cout << cyan("◆") << "  " << paint(finding.concept_label, 232, 234, 242, true)
              << faint("  ·  ") << muted(finding.correspondence_key) << "\n\n";

    if (history.empty()) {
        std::cout << amber("○ no persisted history yet") << '\n'
                  << faint("Run dryc scan/guard/gate once to record this finding.") << "\n\n";
        return;
    }

    std::cout << faint("time                     state       shape        occurrences   potential") << '\n';
    std::cout << faint("────────────────────────────────────────────────────────────────────────") << '\n';
    for (const auto &entry : history) {
        std::string state = entry.state;
        std::string painted_state;
        if (state == "new") painted_state = cyan("new      ");
        else if (state == "updated") painted_state = amber("updated  ");
        else if (state == "absent") painted_state = success("absent   ");
        else painted_state = faint("stable   ");

        std::string shape = entry.fingerprint.size() > 10
            ? entry.fingerprint.substr(0, 10) : entry.fingerprint;
        std::cout << muted(entry.created_utc) << "  " << painted_state << "  "
                  << faint(shape) << "  "
                  << std::setw(5) << entry.occurrences << faint(" impl") << "      "
                  << danger("−" + std::to_string(entry.estimated_removable_lines))
                  << faint(" LOC") << '\n';
    }
    std::cout << "\n" << faint("A finding keeps this journal by correspondence identity, not line number.")
              << "\n\n";
}

void Terminal::show_verification_config(const VerificationConfig &config, bool created) const {
    std::cout << '\n' << accent("dryc") << faint("  /  verification contract") << "\n\n";
    if (config.commands.empty()) {
        std::cout << amber("○ no verification contract") << '\n'
                  << faint("Run dryc init in a CMake/Make project, or create .dryc/config with build/test commands.")
                  << "\n\n";
        return;
    }
    std::cout << (created ? success("◆ created") : cyan("◆ configured"))
              << faint("  ") << muted(config.path.string()) << "\n\n";
    for (const auto &command : config.commands) {
        std::cout << faint("  ├─ ") << cyan(command.name) << faint("  ")
                  << muted(command.command) << '\n';
    }
    std::cout << "\n" << faint("dryc will run these commands exactly, from the project root.") << "\n\n";
}

void Terminal::show_verification(const VerificationRun &run) const {
    std::cout << '\n' << accent("dryc") << faint("  /  verify") << "\n\n";
    std::cout << (run.passed ? success("◆ VERIFIED") : danger("◆ VERIFICATION FAILED"))
              << faint("  ·  ") << cyan(verification_level_name(run.level))
              << faint("  ·  ") << muted(run.evidence_id) << "\n\n";
    if (run.commands.empty()) {
        std::cout << amber("○ no commands configured") << "\n\n";
        return;
    }
    for (std::size_t i = 0; i < run.commands.size(); ++i) {
        const auto &command = run.commands[i];
        const bool last = i + 1 == run.commands.size();
        const std::string edge = last ? "╰─" : "├─";
        std::cout << faint("  " + edge + " ")
                  << (command.passed ? success("●") : danger("●")) << ' '
                  << paint(command.name, 232, 234, 242, true)
                  << faint("  " + std::to_string(command.duration_ms) + "ms")
                  << faint("  exit " + std::to_string(command.exit_code)) << '\n';
        if (!command.passed && !command.output_tail.empty()) {
            std::istringstream lines(command.output_tail);
            std::string line;
            std::vector<std::string> tail;
            while (std::getline(lines, line)) {
                tail.push_back(line);
                if (tail.size() > 5) tail.erase(tail.begin());
            }
            for (const auto &item : tail) std::cout << faint("       │ ") << muted(item) << '\n';
        }
    }
    std::cout << "\n" << faint("evidence saved under .dryc/evidence/") << "\n\n";
}

void Terminal::show_gate(const GateResult &result) const {
    std::cout << '\n' << accent("dryc") << faint("  /  gate") << "\n\n";
    std::cout << (result.passed ? success("◆ ACCEPT") : danger("◆ HOLD"))
              << faint("  patch contract") << "\n\n";

    const auto check = [&](std::string_view name, bool passed, const std::string &detail, bool last) {
        std::cout << faint(std::string("  ") + (last ? "╰─ " : "├─ "))
                  << (passed ? success("●") : danger("●")) << ' '
                  << paint(name, 232, 234, 242, true) << faint("  ") << muted(detail) << '\n';
    };

    const auto has_violation = [&](std::string_view prefix) {
        return std::any_of(result.guard.violations.begin(), result.guard.violations.end(),
            [&](const std::string &violation) { return violation.rfind(prefix, 0) == 0; });
    };
    const bool source_contract = result.guard.has_reference && !has_violation("source grew");
    const bool clone_contract = result.guard.has_reference && !has_violation("clone surface grew");

    check("build/tests", result.verification.passed && !result.verification.commands.empty(),
          result.verification.commands.empty() ? "unconfigured" : verification_level_name(result.verification.level), false);
    check("source", source_contract,
          result.guard.has_reference ? signed_number(result.guard.delta.lines) + " LOC" : "no baseline", false);
    check("clone surface", clone_contract,
          result.guard.has_reference ? signed_number(result.guard.delta.duplicate_surface_lines) + " LOC" : "no baseline", false);
    const bool identity_contract = result.guard.has_reference &&
        result.guard.baseline_integrity_ok && result.guard.delta.analysis_compatible;
    std::string identity_detail;
    if (!result.guard.has_reference) identity_detail = "no baseline";
    else if (!result.guard.baseline_integrity_ok) identity_detail = "baseline ledger mismatch";
    else if (!result.guard.delta.analysis_compatible) identity_detail = "analysis changed";
    else identity_detail = "baseline + analysis intact";
    check("identity", identity_contract, identity_detail, true);

    if (!result.passed) {
        std::cout << "\n" << danger("The patch does not earn acceptance yet.") << '\n';
        for (const auto &violation : result.guard.violations) {
            std::cout << faint("  ╰─ ") << amber(violation) << '\n';
        }
        if (result.verification.commands.empty()) {
            std::cout << faint("  ╰─ ") << amber("verification contract is not configured") << '\n';
        } else if (!result.verification.passed) {
            std::cout << faint("  ╰─ ") << amber("build/test verification failed") << '\n';
        }
    } else {
        std::cout << "\n" << success("The patch satisfies the compression policy and project checks.") << '\n';
    }
    if (!result.verification.evidence_id.empty()) {
        std::cout << faint("evidence  ") << muted(result.verification.evidence_id) << '\n';
    }
    std::cout << '\n';
}

void Terminal::show_mission_started(const MissionContract &mission) const {
    std::cout << '\n' << accent("dryc") << faint("  /  mission") << "\n\n";
    std::cout << success("◆ ARMED") << faint("  mission ")
              << paint(mission.mission_id, 232, 234, 242, true) << '\n';
    std::cout << faint("  target      #") << cyan(std::to_string(mission.target_id))
              << faint("  ·  ") << paint(mission.target_concept, 224, 227, 238, true) << '\n';
    std::cout << faint("  objective   ") << danger("−" + std::to_string(mission.target_removable_lines))
              << faint(" LOC potential  ·  ") << muted(std::to_string(mission.target_occurrences) + " implementations") << '\n';
    std::cout << faint("  authority   baseline ") << success(mission.baseline_run_id)
              << faint("  ·  generation ") << muted(std::to_string(mission.baseline_generation)) << "\n\n";
    std::cout << faint("authorized surface") << '\n';
    for (std::size_t i = 0; i < mission.allowed_files.size(); ++i) {
        std::cout << faint(std::string("  ") + (i + 1 == mission.allowed_files.size() ? "╰─ " : "├─ "))
                  << cyan(mission.allowed_files[i].string()) << '\n';
    }
    std::cout << "\n" << faint("contract     ")
              << paint("target ↓  ·  clone pressure ≤  ·  LOC ≤  ·  scope exact  ·  tests pass",
                       224, 227, 238, true) << '\n';
    std::cout << faint("next         ") << accent("edit only the authorized files, then run `dryc mission gate`")
              << "\n\n";
}

void Terminal::show_mission_check(const MissionContract &mission, const MissionCheck &check) const {
    std::cout << '\n' << accent("dryc") << faint("  /  mission status") << "\n\n";
    std::cout << (check.passed() ? success("◆ READY") : cyan("◆ ACTIVE"))
              << faint("  ") << muted(mission.mission_id) << "\n\n";
    const auto row = [&](std::string_view name, bool ok, const std::string &detail) {
        std::cout << "  " << (ok ? success("●") : danger("●")) << ' '
                  << paint(name, 232, 234, 242, true) << faint("  ") << muted(detail) << '\n';
    };
    row("scope", check.scope_ok,
        check.out_of_scope_files.empty() ? std::to_string(check.changed_files.size()) + " changed · all authorized"
                                         : std::to_string(check.out_of_scope_files.size()) + " unauthorized");
    row("target", check.target_improved,
        std::string(mission_target_state_name(check.target_state)) + " · " +
        std::to_string(check.target_current_removable_lines) + " LOC potential");
    row("source", check.source_non_growing, signed_number(check.delta.lines) + " LOC");
    row("clone pressure", check.clone_pressure_non_growing,
        signed_number(check.delta.duplicate_surface_lines) + " verified LOC");
    row("authority", check.baseline_unchanged && check.protected_state_ok && check.analysis_compatible,
        check.baseline_unchanged && check.protected_state_ok && check.analysis_compatible
            ? "baseline + config + analysis intact" : "contract identity changed");
    row("new verified", check.no_new_verified_findings,
        check.new_verified_findings.empty() ? "0" : std::to_string(check.new_verified_findings.size()));

    if (!check.out_of_scope_files.empty()) {
        std::cout << "\n" << danger("out of scope") << '\n';
        for (const auto &path : check.out_of_scope_files) {
            std::cout << faint("  ╰─ ") << amber(path.string()) << '\n';
        }
    }
    std::cout << "\n" << faint("next  ")
              << (check.passed() ? success(check.next_action) : amber(check.next_action)) << "\n\n";
}

void Terminal::show_mission_gate(const MissionGateResult &result) const {
    std::cout << '\n' << accent("dryc") << faint("  /  mission gate") << "\n\n";
    std::cout << (result.passed ? success("◆ MISSION GREEN") : danger("◆ MISSION HELD"))
              << faint("  ") << muted(result.mission.mission_id) << "\n\n";
    const auto row = [&](std::string_view name, bool ok, const std::string &detail) {
        std::cout << "  " << (ok ? success("●") : danger("●")) << ' '
                  << paint(name, 232, 234, 242, true) << faint("  ") << muted(detail) << '\n';
    };
    row("target", result.check.target_improved,
        std::string(mission_target_state_name(result.check.target_state)));
    row("scope", result.check.scope_ok,
        result.check.out_of_scope_files.empty() ? "exact" : std::to_string(result.check.out_of_scope_files.size()) + " unauthorized");
    row("source", result.check.source_non_growing, signed_number(result.check.delta.lines) + " LOC");
    row("clone pressure", result.check.clone_pressure_non_growing,
        signed_number(result.check.delta.duplicate_surface_lines) + " verified LOC");
    row("new verified", result.check.no_new_verified_findings,
        std::to_string(result.check.new_verified_findings.size()));
    row("authority", result.check.baseline_unchanged && result.check.protected_state_ok && result.check.analysis_compatible,
        "baseline · config · analysis");
    row("build/tests", result.verification.passed && !result.verification.commands.empty(),
        result.verification.commands.empty() ? "unconfigured" : verification_level_name(result.verification.level));

    if (result.passed) {
        std::cout << "\n" << success("The mission earned a green gate.") << '\n'
                  << faint("The agent must stop here. A supervisor may close it with `dryc mission accept --accept`.") << '\n';
    } else {
        std::cout << "\n" << danger("Do not broaden the patch. Fix the contract failure in place.") << '\n';
        for (const auto &violation : result.check.violations) {
            std::cout << faint("  ╰─ ") << amber(violation) << '\n';
        }
        if (result.verification.commands.empty()) {
            std::cout << faint("  ╰─ ") << amber("verification contract is not configured") << '\n';
        } else if (!result.verification.passed) {
            std::cout << faint("  ╰─ ") << amber("build/test verification failed") << '\n';
        }
        std::cout << faint("next  ") << amber(result.check.next_action) << '\n';
    }
    std::cout << faint("evidence  ") << muted(result.evidence_id) << "\n\n";
}

void Terminal::show_dependencies(const ScanReport &report,
                                 bool include_system,
                                 std::size_t max_per_translation_unit) const {
    std::map<std::filesystem::path, std::vector<const DependencyEdge *>> by_tu;
    std::size_t system_hidden = 0;
    for (const auto &edge : report.semantic.dependency_edges) {
        if (edge.system && !include_system) {
            ++system_hidden;
            continue;
        }
        by_tu[edge.translation_unit].push_back(&edge);
    }

    std::cout << '\n' << accent("dryc") << faint("  /  compiler-observed dependency topology") << '\n';
    std::cout << paint(short_path(report.root), 232, 234, 242, true)
              << faint("  ·  ") << muted(backend_name(report.semantic.backend))
              << faint("  ·  ") << cyan(std::to_string(report.semantic.dependency_edges.size()) + " edges")
              << "\n\n";

    if (report.semantic.backend != AnalysisBackend::clang_ast || !report.semantic.available) {
        std::cout << amber("○ dependency truth requires the native Clang backend") << '\n'
                  << faint("  run with --backend clang and a compilation database for compiler-observed edges")
                  << "\n\n";
        return;
    }
    if (by_tu.empty()) {
        std::cout << amber("○ no dependency edges matched this view") << "\n\n";
        return;
    }

    for (const auto &[tu, edges] : by_tu) {
        std::cout << success("●") << ' ' << paint(short_path(tu), 232, 234, 242, true)
                  << faint("  ·  ") << muted(std::to_string(edges.size()) + " dependencies") << '\n';
        const std::size_t shown = std::min(max_per_translation_unit, edges.size());
        for (std::size_t i = 0; i < shown; ++i) {
            const auto &edge = *edges[i];
            const bool last = i + 1 == shown;
            const std::string branch = last ? "╰─" : "├─";
            std::cout << faint("  " + branch + " ")
                      << (edge.system ? muted(short_path(edge.dependency)) : cyan(short_path(edge.dependency)))
                      << faint(edge.system ? "  system" : "  project") << '\n';
        }
        if (edges.size() > shown) {
            std::cout << faint("  ╰─ … " + std::to_string(edges.size() - shown) + " more") << '\n';
        }
        std::cout << '\n';
    }
    if (!include_system && system_hidden > 0) {
        std::cout << faint(std::to_string(system_hidden) +
                           " system-header edges hidden · use --include-system to reveal them") << "\n\n";
    }
}

void Terminal::show_impact(const ImpactReport &impact) const {
    std::cout << '\n' << accent("dryc") << faint("  /  change impact") << '\n';
    std::cout << paint(short_path(impact.target), 232, 234, 242, true)
              << faint("  ·  blast radius before you edit") << "\n\n";

    if (!impact.dependency_graph_available) {
        std::cout << amber("○ native dependency graph unavailable") << '\n'
                  << faint("  impact is partial; run with --backend clang for compiler-observed TU edges")
                  << "\n\n";
    }

    std::cout << cyan("◆ ") << paint(std::to_string(impact.translation_units.size()), 232, 234, 242, true)
              << faint(" affected translation units") << '\n';
    for (std::size_t i = 0; i < impact.translation_units.size(); ++i) {
        const bool last = i + 1 == impact.translation_units.size();
        std::cout << faint(std::string("  ") + (last ? "╰─ " : "├─ "))
                  << muted(short_path(impact.translation_units[i])) << '\n';
    }

    std::cout << '\n' << cyan("◆ ") << paint(std::to_string(impact.functions.size()), 232, 234, 242, true)
              << faint(" functions in the semantic blast radius") << '\n';
    const std::size_t shown = std::min<std::size_t>(impact.functions.size(), 12);
    for (std::size_t i = 0; i < shown; ++i) {
        std::cout << faint("  · ") << muted(impact.functions[i]) << '\n';
    }
    if (impact.functions.size() > shown) {
        std::cout << faint("  · … " + std::to_string(impact.functions.size() - shown) + " more") << '\n';
    }

    std::cout << '\n'
              << accent(std::to_string(impact.finding_ids.size())) << faint(" findings touched")
              << faint("  ·  ") << cyan(std::to_string(impact.call_edges)) << faint(" call edges connected")
              << "\n\n";
    if (!impact.finding_ids.empty()) {
        std::cout << faint("findings  ");
        for (std::size_t i = 0; i < impact.finding_ids.size(); ++i) {
            if (i) std::cout << faint(" · ");
            std::cout << accent("#" + std::to_string(impact.finding_ids[i]));
            if (i == 11 && impact.finding_ids.size() > 12) {
                std::cout << faint(" · …");
                break;
            }
        }
        std::cout << "\n\n";
    }
}

void Terminal::show_doctor() const {
    std::cout << '\n' << accent("dryc") << faint("  /  doctor") << "\n\n";
    const char *on = options_.unicode ? "●" : "+";
    const char *off = options_.unicode ? "○" : "-";
    std::cout << success(on) << " platform     " << platform_runtime_name() << '\n';
    std::cout << (interactive_ ? success(on) : faint(off))
              << " terminal     " << (interactive_ ? "interactive" : "non-interactive") << '\n';
    std::cout << (options_.color ? success(on) : faint(off))
              << " truecolor    " << (options_.color ? "enabled" : "disabled") << '\n';
    std::cout << (options_.hyperlinks ? success(on) : faint(off))
              << " hyperlinks   " << (options_.hyperlinks ? "enabled" : "disabled") << '\n';
    std::cout << (clang_backend_compiled() ? success(on) : amber(off))
              << " clang AST    " << clang_backend_status() << '\n';
    std::cout << (clang_dependency_scanner_compiled() ? success(on) : amber(off))
              << " dep scan     " << clang_dependency_scanner_status() << '\n';
    std::cout << success(on) << " txn commit   " << transaction_durability_status() << '\n';
    std::cout << faint("  width        ") << width_ << " columns\n\n";
}

void Terminal::show_incremental_plan(const IncrementalPlan &plan, std::size_t limit) const {
    std::cout << '\n' << accent("dryc") << faint("  /  change frontier") << "\n\n";
    if (!plan.graph_available) {
        std::cout << danger("◆ NO PROJECT MEMORY") << "\n  run `dryc scan` first\n\n";
        return;
    }
    const std::string state = plan.source_changes.empty() ? success("CLEAN") : amber("CHANGED");
    std::cout << "  " << state << "   " << plan.source_changes.size() << " source changes   "
              << plan.affected_translation_units.size() << " TUs   "
              << plan.affected_symbols.size() << " symbols   "
              << plan.affected_detector_support.size() << " support   "
              << plan.affected_findings.size() << " findings\n\n";
    if (!plan.source_changes.empty()) {
        std::cout << muted("SOURCE DELTA") << '\n';
        const std::size_t visible = std::min(plan.source_changes.size(), limit);
        for (std::size_t i = 0; i < visible; ++i) {
            const auto &change = plan.source_changes[i];
            const char *marker = change.kind == SourceChangeKind::added ? "+" :
                                 change.kind == SourceChangeKind::removed ? "-" : "~";
            std::cout << "  " << cyan(marker) << " " << change.path.string() << "  "
                      << faint(source_change_kind_name(change.kind)) << '\n';
        }
        if (plan.source_changes.size() > visible)
            std::cout << faint("  … +" + std::to_string(plan.source_changes.size() - visible) + " more") << '\n';
        std::cout << '\n';
    }
    const auto percent = [](std::size_t part, std::size_t total) {
        return total == 0 ? 0.0 : (100.0 * static_cast<double>(part) / static_cast<double>(total));
    };
    std::cout << muted("RECOMPUTATION FRONTIER") << '\n'
              << "  translation units   " << plan.affected_translation_units.size() << " / "
              << plan.total_translation_units << "  " << faint(std::to_string(static_cast<int>(percent(
                     plan.affected_translation_units.size(), plan.total_translation_units))) + "%") << '\n'
              << "  symbols             " << plan.affected_symbols.size() << " / " << plan.total_symbols << '\n'
              << "  call edges          " << plan.affected_call_edges << " / " << plan.total_call_edges << '\n'
              << "  findings affected   " << plan.affected_findings.size() << " / " << plan.total_findings << '\n'
              << "  findings reusable   " << plan.reusable_findings.size() << '\n'
              << "  support predicted   " << plan.affected_detector_support.size() << " / "
              << plan.total_detector_support << '\n'
              << "  reverse-call depth  " << plan.call_depth << "\n";
    std::cout << "\n" << muted("LAST COMMITTED EXECUTION") << '\n'
              << "  planned support     " << plan.last_execution.predicted_support << '\n'
              << "  support invalidated " << plan.last_execution.actual_support_invalidations << '\n'
              << "  contributions       " << plan.last_execution.contributions_replayed << " replayed / "
              << plan.last_execution.contributions_executed << " executed / "
              << plan.last_execution.actual_contributions_rebuilt << " rebuilt\n"
              << "  detector work       lexical "
              << (plan.last_execution.lexical_executed ? "executed" : "replayed") << ", token "
              << (plan.last_execution.token_executed ? "executed" : "replayed") << ", semantic "
              << (plan.last_execution.semantic_executed ? "executed" : "replayed") << "\n";
    for (const auto &reason : plan.conservative_reasons)
        std::cout << "\n  " << amber("!") << " " << reason;
    std::cout << "\n\n";
}

void Terminal::show_graph_query(const GraphQueryResult &result) const {
    std::cout << '\n' << accent("dryc") << faint("  /  graph query") << "\n\n"
              << "  " << cyan(result.selector) << faint(":") << result.term << "\n\n";
    if (!result.files.empty()) {
        std::cout << muted("FILES") << '\n';
        for (const auto &file : result.files) std::cout << "  " << file.string() << '\n';
        std::cout << '\n';
    }
    if (!result.functions.empty()) {
        std::cout << muted("FUNCTIONS") << '\n';
        for (const auto &fn : result.functions)
            std::cout << "  " << success("●") << " " << fn.name << "  "
                      << faint(fn.location.path.filename().string() + ":" + std::to_string(fn.location.line_begin)) << '\n';
        std::cout << '\n';
    }
    if (!result.finding_ids.empty()) {
        std::cout << muted("FINDINGS") << "  ";
        for (const auto id : result.finding_ids) std::cout << "#" << id << " ";
        std::cout << "\n\n";
    }
    if (!result.call_edges.empty()) {
        std::cout << muted("CALLS") << '\n';
        for (const auto &edge : result.call_edges)
            std::cout << "  " << edge.caller_name << " " << faint("→") << " " << edge.callee_name << '\n';
        std::cout << '\n';
    }
    if (!result.dependency_edges.empty()) {
        std::cout << muted("DEPENDENCIES") << '\n';
        for (const auto &edge : result.dependency_edges)
            std::cout << "  " << edge.translation_unit.filename().string() << " " << faint("→") << " "
                      << edge.dependency.string() << '\n';
        std::cout << '\n';
    }
    if (result.truncated) std::cout << amber("result truncated by --limit") << "\n\n";
}

} // namespace dryc
