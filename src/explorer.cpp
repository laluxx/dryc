#include "dryc/explorer.hpp"
#include "dryc/state.hpp"
#include "dryc/platform.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <cctype>
#include <string>
#include <string_view>
#include <vector>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <conio.h>
#else
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace dryc {
namespace {

std::size_t terminal_width() { return console_width(100); }

std::string paint(std::string_view text, int r, int g, int b, bool color, bool bold = false) {
    if (!color) return std::string(text);
    std::ostringstream out;
    out << "\033[" << (bold ? "1;" : "") << "38;2;" << r << ';' << g << ';' << b << 'm'
        << text << "\033[0m";
    return out.str();
}

std::string faint(std::string_view text, bool color) {
    return paint(text, 116, 122, 138, color);
}

std::vector<std::string> source_excerpt(const CloneLocation &location, std::size_t radius = 3) {
    std::ifstream input(location.path);
    if (!input) return {};
    const std::size_t begin = location.line_begin > radius ? location.line_begin - radius : 1;
    const std::size_t end = location.line_end + radius;
    std::vector<std::string> lines;
    std::string line;
    std::size_t number = 0;
    while (std::getline(input, line)) {
        ++number;
        if (number < begin) continue;
        if (number > end) break;
        std::ostringstream formatted;
        formatted << number << '\t' << line;
        lines.push_back(formatted.str());
    }
    return lines;
}

std::string basename(const std::filesystem::path &path) {
    const auto name = path.filename().string();
    return name.empty() ? path.string() : name;
}

std::string lowercase(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

std::vector<std::size_t> matching_findings(const ProjectGraph &graph, std::string_view filter) {
    std::vector<std::size_t> result;
    const std::string needle = lowercase(std::string(filter));
    for (std::size_t i = 0; i < graph.findings.size(); ++i) {
        const auto &finding = graph.findings[i];
        bool match = needle.empty() || lowercase(finding.concept_label).find(needle) != std::string::npos ||
                     std::to_string(finding.id).find(needle) != std::string::npos;
        if (!match) {
            for (const auto &location : finding.locations) {
                if (lowercase(location.path.string()).find(needle) != std::string::npos) {
                    match = true;
                    break;
                }
            }
        }
        if (match) result.push_back(i);
    }
    return result;
}

std::string function_name_for_role(const ProjectGraph &graph, std::string_view role) {
    const auto it = std::find_if(graph.functions.begin(), graph.functions.end(), [&](const FunctionFact &function) {
        return function.symbol_id == role;
    });
    return it == graph.functions.end() ? std::string(role) : it->name;
}

std::pair<std::size_t, std::size_t> call_degree(const ProjectGraph &graph, std::string_view symbol) {
    std::size_t callers = 0;
    std::size_t callees = 0;
    for (const auto &edge : graph.call_edges) {
        if (edge.callee_symbol == symbol) ++callers;
        if (edge.caller_symbol == symbol) ++callees;
    }
    return {callers, callees};
}

#ifndef _WIN32
bool read_escape_tail(char &direction) {
    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(STDIN_FILENO, &readfds);
    timeval timeout{};
    timeout.tv_usec = 30000;
    const int ready = ::select(STDIN_FILENO + 1, &readfds, nullptr, nullptr, &timeout);
    if (ready <= 0) return false;
    char first = 0;
    if (::read(STDIN_FILENO, &first, 1) != 1 || first != '[') return false;
    FD_ZERO(&readfds);
    FD_SET(STDIN_FILENO, &readfds);
    timeout = timeval{};
    timeout.tv_usec = 30000;
    if (::select(STDIN_FILENO + 1, &readfds, nullptr, nullptr, &timeout) <= 0) return false;
    return ::read(STDIN_FILENO, &direction, 1) == 1;
}
#endif

constexpr char kArrowUp = '\x11';
constexpr char kArrowDown = '\x12';

bool read_input_char(char &ch) {
#ifdef _WIN32
    const int value = ::_getch();
    if (value == 0 || value == 224) {
        const int extended = ::_getch();
        if (extended == 72) ch = kArrowUp;
        else if (extended == 80) ch = kArrowDown;
        else ch = 0;
        return true;
    }
    ch = static_cast<char>(value);
    return true;
#else
    return ::read(STDIN_FILENO, &ch, 1) == 1;
#endif
}

struct RawTerminal {
    bool active{};
    bool alternate{};
#ifdef _WIN32
    HANDLE output_handle{INVALID_HANDLE_VALUE};
    DWORD old_output_mode{};
#else
    termios old{};
#endif

    explicit RawTerminal(bool use_alternate) : alternate(use_alternate) {
#ifdef _WIN32
        prepare_console_output();
        output_handle = ::GetStdHandle(STD_OUTPUT_HANDLE);
        if (output_handle == INVALID_HANDLE_VALUE || output_handle == nullptr) return;
        if (::GetConsoleMode(output_handle, &old_output_mode) == 0) return;
        if (::SetConsoleMode(output_handle,
                             old_output_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0) return;
        active = true;
#else
        if (::tcgetattr(STDIN_FILENO, &old) != 0) return;
        termios raw = old;
        raw.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO));
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        if (::tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) != 0) return;
        active = true;
#endif
        if (alternate) std::cout << "\033[?1049h";
        std::cout << "\033[?25l" << std::flush;
    }

    ~RawTerminal() {
        if (!active) return;
        std::cout << "\033[?25h";
        if (alternate) std::cout << "\033[?1049l";
        std::cout << std::flush;
#ifdef _WIN32
        (void)::SetConsoleMode(output_handle, old_output_mode);
#else
        (void)::tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
#endif
    }
};

std::vector<std::string> render_frame(const ProjectGraphStatus &status,
                                      const std::optional<RunSnapshot> &latest_run,
                                      const std::vector<std::size_t> &matches,
                                      std::size_t selected,
                                      std::string_view filter,
                                      bool search_mode,
                                      const ExplorerOptions &options) {
    std::vector<std::string> out;
    const auto &graph = status.graph;
    const std::size_t width = terminal_width();
    const auto dot = options.unicode ? "●" : "*";
    const auto arrow = options.unicode ? "▶" : ">";
    const auto rule = options.unicode ? "━" : "-";

    std::string header = paint("dryc", 238, 107, 154, options.color, true) +
        "  /  project explorer   " + paint(graph.root.filename().string(), 108, 182, 255, options.color, true);
    out.push_back(header);
    out.push_back(std::string(std::min<std::size_t>(width, 88), rule[0]));

    std::ostringstream summary;
    summary << paint(dot, 80, 210, 150, options.color) << " " << graph.source_files.size() << " files   "
            << graph.functions.size() << " functions   " << graph.call_edges.size() << " calls   "
            << graph.findings.size() << " findings   "
            << (status.fresh ? paint("fresh", 80, 210, 150, options.color, true)
                             : paint("stale", 240, 95, 95, options.color, true));
    out.push_back(summary.str());
    if (latest_run && (latest_run->canonical_findings_reused + latest_run->canonical_findings_rebuilt) > 0) {
        const std::size_t retained = latest_run->canonical_findings_reused;
        const std::size_t rebuilt = latest_run->canonical_findings_rebuilt;
        const std::size_t total = retained + rebuilt;
        constexpr std::size_t bar_width = 20;
        const std::size_t retained_cells = total == 0 ? 0 :
            std::min(bar_width, retained * bar_width / total);
        const std::string full = options.unicode ? "█" : "#";
        const std::string empty = options.unicode ? "░" : ".";
        std::ostringstream fusion;
        fusion << faint("fusion  ", options.color);
        for (std::size_t i = 0; i < bar_width; ++i) {
            fusion << (i < retained_cells
                ? paint(full, 80, 210, 150, options.color)
                : paint(empty, 86, 91, 108, options.color));
        }
        fusion << "  " << paint(std::to_string(retained) + " retained", 80, 210, 150, options.color, true)
               << faint("  ·  ", options.color)
               << (rebuilt == 0
                    ? faint("0 rebuilt", options.color)
                    : paint(std::to_string(rebuilt) + " rebuilt", 255, 190, 92, options.color, true));
        if (latest_run->canonical_support_invalidations != 0) {
            fusion << faint("  ·  ", options.color)
                   << paint(std::to_string(latest_run->canonical_support_invalidations) + " invalidated",
                            238, 107, 154, options.color);
        }
        out.push_back(fusion.str());
    }
    if (!status.transaction_id.empty()) {
        const auto tx = status.transaction_id.substr(0, std::min<std::size_t>(12, status.transaction_id.size()));
        const auto gen = status.graph_generation.substr(0, std::min<std::size_t>(12, status.graph_generation.size()));
        std::ostringstream transaction;
        transaction << faint("transaction  ", options.color) << paint(tx, 238, 107, 154, options.color, true);
        if (latest_run) {
            transaction << faint("  ·  source → ", options.color)
                        << latest_run->canonical_contributions_rebuilt << faint(" dirty support → ", options.color)
                        << latest_run->canonical_findings_reused << faint(" retained / ", options.color)
                        << latest_run->canonical_findings_rebuilt << faint(" rebuilt", options.color);
        }
        transaction << faint("  ·  graph ", options.color) << gen;
        out.push_back(transaction.str());

        const auto &execution = graph.detector_execution;
        std::ostringstream evidence;
        evidence << faint("execution    planned ", options.color) << execution.predicted_support
                 << faint(" support · actual ", options.color) << execution.actual_support_invalidations
                 << faint(" invalidated / ", options.color) << execution.actual_contributions_rebuilt
                 << faint(" rebuilt · ", options.color) << execution.contributions_replayed
                 << faint(" replayed / ", options.color) << execution.contributions_executed
                 << faint(" executed", options.color);
        out.push_back(evidence.str());
    }
    if (search_mode || !filter.empty()) {
        const std::string cursor = search_mode ? "_" : "";
        out.push_back(paint("/", 255, 207, 105, options.color, true) + std::string(filter) + cursor +
                      faint("   " + std::to_string(matches.size()) + "/" + std::to_string(graph.findings.size()), options.color));
    } else {
        out.push_back(faint("/ search findings", options.color));
    }
    out.push_back("");

    if (graph.findings.empty()) {
        out.push_back("No persisted findings. Run `dryc scan` first.");
        out.push_back("");
        out.push_back("q quit");
        return out;
    }
    if (matches.empty()) {
        out.push_back(paint("NO MATCH", 240, 95, 95, options.color, true) + faint("  Esc clears the filter", options.color));
        out.push_back("");
        out.push_back(paint("/", 255, 207, 105, options.color, true) + " search   " +
                      paint("Esc", 108, 182, 255, options.color, true) + " clear   " +
                      paint("q", 238, 107, 154, options.color, true) + " quit");
        return out;
    }

    const std::size_t visible = std::max<std::size_t>(1, options.list_limit);
    const std::size_t half = visible / 2;
    std::size_t start = selected > half ? selected - half : 0;
    if (start + visible > matches.size())
        start = matches.size() > visible ? matches.size() - visible : 0;
    const std::size_t finish = std::min(matches.size(), start + visible);

    out.push_back(paint("FINDINGS", 138, 142, 155, options.color, true));
    for (std::size_t i = start; i < finish; ++i) {
        const auto &finding = graph.findings[matches[i]];
        std::ostringstream line;
        line << (i == selected ? paint(arrow, 238, 107, 154, options.color, true) : " ") << ' '
             << (i == selected ? paint(std::to_string(finding.id), 255, 207, 105, options.color, true)
                               : std::to_string(finding.id)) << "  "
             << finding.concept_label;
        if (!finding.locations.empty()) {
            line << "  " << paint(basename(finding.locations.front().path) + ":" +
                                      std::to_string(finding.locations.front().line_begin),
                                  108, 182, 255, options.color);
        }
        out.push_back(line.str());
    }

    out.push_back("");
    const auto &finding = graph.findings[matches[selected]];
    out.push_back(paint("DETAIL", 138, 142, 155, options.color, true) + "  " +
                  paint("#" + std::to_string(finding.id), 255, 207, 105, options.color, true) +
                  "  " + finding.concept_label + faint("  ·  ", options.color) +
                  faint(std::to_string(finding.locations.size()) + " occurrences", options.color));
    for (std::size_t i = 0; i < std::min<std::size_t>(finding.locations.size(), 4); ++i) {
        const auto &loc = finding.locations[i];
        out.push_back("  " + basename(loc.path) + ":" + std::to_string(loc.line_begin) + "-" +
                      std::to_string(loc.line_end));
    }
    if (!finding.semantic_roles.empty()) {
        out.push_back("");
        out.push_back(paint("SEMANTIC CONTEXT", 138, 142, 155, options.color, true));
        for (std::size_t i = 0; i < std::min<std::size_t>(finding.semantic_roles.size(), 3); ++i) {
            const auto &role = finding.semantic_roles[i];
            const auto [callers, callees] = call_degree(graph, role);
            out.push_back("  " + function_name_for_role(graph, role) + faint("  ·  ", options.color) +
                          faint(std::to_string(callers) + " callers  " + std::to_string(callees) + " callees", options.color));
        }
        if (finding.semantic_roles.size() > 3)
            out.push_back(faint("  … +" + std::to_string(finding.semantic_roles.size() - 3) + " semantic roles", options.color));
    }
    if (!finding.locations.empty()) {
        const auto excerpt = source_excerpt(finding.locations.front());
        if (!excerpt.empty()) {
            out.push_back("");
            out.push_back(paint("SOURCE", 138, 142, 155, options.color, true));
            const std::size_t max_source = std::min<std::size_t>(excerpt.size(), 9);
            for (std::size_t i = 0; i < max_source; ++i) {
                std::string line = excerpt[i];
                if (line.size() > width - std::min<std::size_t>(width, 4)) line.resize(width > 4 ? width - 4 : width);
                out.push_back("  " + line);
            }
        }
    }
    out.push_back("");
    out.push_back(paint("j/k", 108, 182, 255, options.color, true) + " move   " +
                  paint("g/G", 108, 182, 255, options.color, true) + " first/last   " +
                  paint("/", 255, 207, 105, options.color, true) + " search   " +
                  paint("Esc", 108, 182, 255, options.color, true) + " clear   " +
                  paint("q", 238, 107, 154, options.color, true) + " quit   " +
                  paint("?", 255, 207, 105, options.color, true) + " help");
    return out;
}

void write_frame(const std::vector<std::string> &lines, bool alternate, std::size_t previous_lines) {
    if (alternate) {
        std::cout << "\033[H\033[2J";
    } else if (previous_lines != 0) {
        std::cout << "\033[" << previous_lines << "A\r\033[J";
    }
    for (const auto &line : lines) std::cout << line << "\033[K\n";
    std::cout << std::flush;
}

} // namespace

int run_explorer(const ProjectGraphStatus &status, const ExplorerOptions &options) {
    if (!status.available) {
        std::cerr << "dryc: no persisted project graph; run `dryc scan` first\n";
        return 4;
    }
    if (!stdin_is_terminal() || !stdout_is_terminal()) {
        std::cout << "dryc explorer requires an interactive TTY; use `dryc graph --format json` for scripts\n";
        return 2;
    }

    RawTerminal terminal(options.ui_mode == ExplorerUiMode::alternate_screen);
    if (!terminal.active) {
        std::cerr << "dryc: could not enter raw terminal mode\n";
        return 1;
    }

    const auto latest_run = load_latest_run(status.graph.root);
    std::size_t selected = 0;
    std::size_t previous_lines = 0;
    bool help = false;
    bool search_mode = false;
    std::string filter;
    std::size_t last_finding_id = 0;
    for (;;) {
        const auto matches = matching_findings(status.graph, filter);
        if (!matches.empty() && selected >= matches.size()) selected = matches.size() - 1;
        if (!matches.empty()) last_finding_id = status.graph.findings[matches[selected]].id;
        auto frame = render_frame(status, latest_run, matches, selected, filter, search_mode, options);
        if (help) {
            frame.push_back("");
            frame.push_back("Keys: j/down next, k/up previous, g first, G last, / search, Esc clear, q quit, ? help");
            frame.push_back("Inline mode keeps the primary buffer; --ui alternate explicitly owns the full viewport.");
        }
        write_frame(frame, options.ui_mode == ExplorerUiMode::alternate_screen, previous_lines);
        previous_lines = frame.size();

        char ch = 0;
        if (!read_input_char(ch)) break;
        if (search_mode) {
            if (ch == '\n' || ch == '\r') search_mode = false;
            else if (ch == 3) break;
            else if (ch == '\033') { filter.clear(); search_mode = false; selected = 0; }
            else if ((ch == 127 || ch == '\b') && !filter.empty()) { filter.pop_back(); selected = 0; }
            else if (std::isprint(static_cast<unsigned char>(ch)) != 0) { filter.push_back(ch); selected = 0; }
            continue;
        }
        if (ch == 'q' || ch == 3) break;
        if (ch == '/' ) { search_mode = true; continue; }
        if ((ch == 'j' || ch == kArrowDown) && selected + 1 < matches.size()) ++selected;
        else if ((ch == 'k' || ch == kArrowUp) && selected > 0) --selected;
        else if (ch == 'g') selected = 0;
        else if (ch == 'G' && !matches.empty()) selected = matches.size() - 1;
        else if (ch == '?') help = !help;
        else if (ch == '\033') {
#ifdef _WIN32
            filter.clear();
            selected = 0;
#else
            char direction = 0;
            if (read_escape_tail(direction)) {
                if (direction == 'B' && selected + 1 < matches.size()) ++selected;
                if (direction == 'A' && selected > 0) --selected;
            } else {
                filter.clear();
                selected = 0;
            }
#endif
        }
    }
    if (options.ui_mode == ExplorerUiMode::inline_mode && previous_lines != 0) {
        std::cout << "\033[" << previous_lines << "A\r\033[J"
                  << "dryc explorer closed  ·  finding #" << last_finding_id
                  << "\n" << std::flush;
    }
    return 0;
}

} // namespace dryc
