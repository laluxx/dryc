#include "dryc/cli.hpp"
#include "dryc/config.hpp"
#include "dryc/platform.hpp"

#include <algorithm>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string_view>

namespace dryc {
namespace {

constexpr std::string_view kVersion = "0.22.0";

struct HelpStyle {
    bool color{};
    bool unicode{};
};

enum class OptionGroup { common, analysis, project, policy, output, aliases, dependency, scan };

struct OptionSpec {
    OptionGroup group;
    std::vector<std::string> names;
    std::string syntax;
    std::string description;
    std::string default_value;
};

struct CommandSpec {
    std::string name;
    std::string usage;
    std::string description;
    std::string group;
};

const std::vector<CommandSpec> &command_specs() {
    static const std::vector<CommandSpec> specs{
        {"scan", "dryc scan [path] [options]", "Map clone pressure and ranked reduction opportunities", "core"},
        {"oracle", "dryc oracle [path] [options]", "Prove incremental findings equal a clean recomputation", "core"},
        {"inspect", "dryc inspect <id> [path] [options]", "Compare the source behind one finding", "core"},
        {"brief", "dryc brief <id> [path] [options]", "Produce a bounded mission brief for an LLM", "core"},
        {"evidence", "dryc evidence <id> [path] [options]", "Emit one finding evidence bundle", "core"},
        {"mission", "dryc mission <action> ...", "Supervise one authorized refactor end-to-end", "core"},
        {"gate", "dryc gate [path] [options]", "Require project verification plus regression policy", "core"},
        {"status", "dryc status [path] [options]", "Show persistent project memory", "memory"},
        {"audit", "dryc audit [path] [options]", "Audit committed transaction reachability and integrity", "memory"},
        {"gc", "dryc gc [path] [--accept] [options]", "Preview or remove only proven-unreachable transaction generations", "memory"},
        {"compact", "dryc compact [path] --retain <n> [--accept] [options]", "Preview or compact transaction history under an explicit retention policy", "memory"},
        {"trace", "dryc trace <id> [path] [options]", "Show one finding across runs", "memory"},
        {"deps", "dryc deps [path] [options]", "Show compiler-observed dependencies", "memory"},
        {"impact", "dryc impact <file> [path] [options]", "Show the blast radius of changing a file", "memory"},
        {"graph", "dryc graph [path] [options]", "Inspect the persisted reverse semantic graph", "memory"},
        {"changes", "dryc changes [path] [options]", "Plan the semantic change frontier from project memory", "memory"},
        {"query", "dryc query <selector:term> [path] [options]", "Query persisted files, symbols, calls, dependencies, and findings", "memory"},
        {"explore", "dryc explore [path] [options]", "Open the interactive project-memory inspector", "memory"},
        {"baseline", "dryc baseline [path] --accept [options]", "Accept a supervisor-owned reference state", "memory"},
        {"guard", "dryc guard [path] [options]", "Check source and clone pressure against accepted history", "memory"},
        {"sarif", "dryc sarif [path] [options]", "Export SARIF 2.1.0", "setup"},
        {"init", "dryc init [path]", "Discover a project verification contract", "setup"},
        {"verify", "dryc verify [path] [options]", "Run configured build/test evidence", "setup"},
        {"config", "dryc config <show|init> [path] [options]", "Show or initialize project settings", "setup"},
        {"completion", "dryc completion <bash|zsh|fish|powershell>", "Generate shell completion", "setup"},
        {"doctor", "dryc doctor", "Show terminal and native-Clang capabilities", "setup"},
        {"help", "dryc help [command]", "Show human command help", "setup"},
    };
    return specs;
}

const std::vector<OptionSpec> &option_specs() {
    static const std::vector<OptionSpec> specs{
        {OptionGroup::common, {"--help", "-h"}, "-h, --help", "Show focused help for the selected command", ""},
        {OptionGroup::common, {"--help-all"}, "--help-all", "Show the exhaustive reference", ""},
        {OptionGroup::common, {"--help-json"}, "--help-json", "Emit the machine-readable CLI contract", ""},
        {OptionGroup::common, {"--version", "-V"}, "-V, --version", "Print version and build identity", ""},
        {OptionGroup::analysis, {"--backend"}, "--backend <mode>", "Analysis backend: auto | clang | lexical", "auto"},
        {OptionGroup::analysis, {"--compdb", "-p"}, "-p, --compdb <file|dir>", "Explicit compile_commands.json or its directory", "auto-detect"},
        {OptionGroup::analysis, {"--cache", "--no-cache"}, "--cache / --no-cache", "Use or bypass disposable analysis caches", "cache"},
        {OptionGroup::analysis, {"--exclude"}, "--exclude <name>", "Ignore a directory name; repeatable", ""},
        {OptionGroup::analysis, {"--record", "--no-record"}, "--record / --no-record", "Persist or suppress scan run/finding/project-graph history", "record on scan"},
        {OptionGroup::analysis, {"--verify-incremental"}, "--verify-incremental", "Run a clean no-cache oracle and require finding-graph equivalence", "off"},
        {OptionGroup::analysis, {"--oracle-warn"}, "--oracle-warn", "Report oracle divergence without failing closed (diagnostics only)", "fail closed"},
        {OptionGroup::project, {"--config"}, "--config <file>", "Use an explicit dryc project-settings file", ".dryc/settings"},
        {OptionGroup::project, {"--no-config"}, "--no-config", "Ignore project settings and DRYC_CONFIG for this invocation", ""},
        {OptionGroup::project, {"--memory"}, "--memory", "Use the fresh persisted graph instead of rescanning (impact)", ""},
        {OptionGroup::project, {"--force"}, "--force", "Replace an existing settings file (config init only)", ""},
        {OptionGroup::policy, {"--strict"}, "--strict", "Compression contract: reject source LOC growth", ""},
        {OptionGroup::policy, {"--accept"}, "--accept", "Explicit supervisor ceremony for baseline/mission/maintenance mutation", ""},
        {OptionGroup::policy, {"--retain"}, "--retain <n>", "Transaction manifests retained by compaction policy", "configured or explicit"},
        {OptionGroup::output, {"--format"}, "--format <mode>", "Output: terminal | json | sarif where supported", "terminal"},
        {OptionGroup::output, {"--quiet", "-q"}, "-q, --quiet", "Suppress non-essential human scan output", ""},
        {OptionGroup::output, {"--color"}, "--color <mode>", "Color: auto | always | never", "auto"},
        {OptionGroup::output, {"--animation"}, "--animation <mode>", "Live animation: auto | always | never (TTY required)", "auto"},
        {OptionGroup::output, {"--hyperlinks"}, "--hyperlinks <mode>", "OSC-8 links: auto | always | never", "auto"},
        {OptionGroup::output, {"--unicode", "--ascii"}, "--unicode <mode> / --ascii", "Unicode glyphs: auto | always | never", "auto"},
        {OptionGroup::output, {"--ui"}, "--ui <mode>", "Explorer viewport: inline | alternate", "inline"},
        {OptionGroup::output, {"--width"}, "--width <columns>", "Override terminal layout width", "terminal width"},
        {OptionGroup::output, {"--plain"}, "--plain", "Disable color, animation, Unicode glyphs, and OSC-8 hyperlinks", ""},
        {OptionGroup::aliases, {"--json"}, "--json", "Alias for --format json", ""},
        {OptionGroup::aliases, {"--no-color"}, "--no-color", "Alias for --color never", ""},
        {OptionGroup::aliases, {"--no-animate"}, "--no-animate", "Alias for --animation never", ""},
        {OptionGroup::aliases, {"--no-hyperlinks"}, "--no-hyperlinks", "Alias for --hyperlinks never", ""},
        {OptionGroup::dependency, {"--include-system"}, "--include-system", "Include system-header edges in dependency views", "off"},
        {OptionGroup::dependency, {"--max-deps"}, "--max-deps <n>", "Maximum dependency edges rendered per translation unit", "30"},
        {OptionGroup::dependency, {"--call-depth"}, "--call-depth <n>", "Reverse-call expansion depth for impact/change-frontier analysis", "1"},
        {OptionGroup::dependency, {"--limit"}, "--limit <n>", "Maximum rows returned by graph query/change views", "50"},
        {OptionGroup::scan, {"--max-findings"}, "--max-findings <n>", "Presentation budget; never changes regression truth", "50"},
        {OptionGroup::scan, {"--window-lines"}, "--window-lines <n>", "Exact-window span", "8"},
        {OptionGroup::scan, {"--min-nonblank-lines"}, "--min-nonblank-lines <n>", "Minimum nonblank lines in exact windows", "5"},
        {OptionGroup::scan, {"--token-index", "--no-token-index"}, "--token-index / --no-token-index", "Enable or disable advisory near-miss retrieval", "token-index"},
        {OptionGroup::scan, {"--exact-only"}, "--exact-only", "Lexical exact-window analysis only; disables token index", ""},
        {OptionGroup::scan, {"--all-findings"}, "--all-findings", "Show every ranked finding; regression truth is unchanged", ""},
        {OptionGroup::scan, {"--token-gram"}, "--token-gram <n>", "Normalized token k-gram width", "28"},
        {OptionGroup::scan, {"--token-winnow"}, "--token-winnow <n>", "Winnowing window over k-grams", "8"},
        {OptionGroup::scan, {"--token-min-lines"}, "--token-min-lines <n>", "Minimum candidate source span", "4"},
        {OptionGroup::scan, {"--token-min-tokens"}, "--token-min-tokens <n>", "Minimum maximal normalized-token match", "32"},
        {OptionGroup::scan, {"--token-max-frequency"}, "--token-max-frequency <n>", "Suppress overly common token anchors", "48"},
        {OptionGroup::scan, {"--token-max-candidates"}, "--token-max-candidates <n>", "Advisory token-candidate budget", "2048"},
    };
    return specs;
}

HelpStyle help_style() {
    prepare_console_output();
    const bool tty = stdout_is_terminal();
    const char *term = std::getenv("TERM");
    return HelpStyle{
        tty && std::getenv("NO_COLOR") == nullptr,
        term == nullptr || std::string_view(term) != "dumb",
    };
}

std::string paint(std::string_view text, int r, int g, int b,
                  bool bold = false, bool dim = false) {
    const auto style = help_style();
    if (!style.color) return std::string(text);
    std::ostringstream out;
    out << "\033[";
    if (bold) out << "1;";
    if (dim) out << "2;";
    out << "38;2;" << r << ';' << g << ';' << b << 'm'
        << text << "\033[0m";
    return out.str();
}

std::string accent(std::string_view text) { return paint(text, 183, 148, 255, true); }
std::string cyan(std::string_view text) { return paint(text, 104, 211, 255, true); }
std::string muted(std::string_view text) { return paint(text, 126, 134, 154); }
std::string faint(std::string_view text) { return paint(text, 91, 99, 119, false, true); }
std::string green(std::string_view text) { return paint(text, 99, 230, 172, true); }

std::string section(std::string_view text) {
    const auto style = help_style();
    return accent((style.unicode ? "◆ " : "") + std::string(text));
}

void workflow_ribbon() {
    const auto style = help_style();
    const std::string link = style.unicode ? " ━━━━━ " : " ----> ";
    const std::string dot = style.unicode ? "● " : "* ";
    const std::string gate = style.unicode ? "◆ " : "> ";
    std::cout << faint("workflow\n  ")
              << green(dot + std::string("scan")) << faint(link)
              << green(dot + std::string("inspect")) << faint(link)
              << green(dot + std::string("mission")) << faint(link)
              << accent(gate + std::string("gate")) << '\n'
              << faint("    observe        understand        constrain        prove")
              << "\n\n";
}

std::size_t parse_size(std::string_view text, std::string_view flag,
                       std::size_t minimum = 0) {
    if (text.empty()) throw CliUsageError(std::string(flag) + " requires a value");
    std::size_t parsed = 0;
    try {
        const unsigned long long value = std::stoull(std::string(text), &parsed);
        if (parsed != text.size() || value > std::numeric_limits<std::size_t>::max()) {
            throw CliUsageError(std::string(flag) + " is out of range");
        }
        const auto result = static_cast<std::size_t>(value);
        if (result < minimum) {
            throw CliUsageError(std::string(flag) + " must be >= " + std::to_string(minimum));
        }
        return result;
    } catch (const std::invalid_argument &) {
        throw CliUsageError(std::string(flag) + " expects an integer, got '" + std::string(text) + "'");
    } catch (const std::out_of_range &) {
        throw CliUsageError(std::string(flag) + " is out of range");
    }
}

BackendPreference parse_backend(std::string_view value) {
    if (value == "auto") return BackendPreference::automatic;
    if (value == "clang") return BackendPreference::clang;
    if (value == "lexical") return BackendPreference::lexical;
    throw CliUsageError("--backend expects auto|clang|lexical, got '" + std::string(value) + "'");
}

FeatureMode parse_feature_mode(std::string_view value, std::string_view flag) {
    if (value == "auto") return FeatureMode::automatic;
    if (value == "always" || value == "on") return FeatureMode::always;
    if (value == "never" || value == "off") return FeatureMode::never;
    throw CliUsageError(std::string(flag) + " expects auto|always|never, got '" + std::string(value) + "'");
}

OutputMode parse_output(std::string_view value) {
    if (value == "terminal" || value == "human") return OutputMode::terminal;
    if (value == "json") return OutputMode::json;
    if (value == "sarif") return OutputMode::sarif;
    throw CliUsageError("--format expects terminal|json|sarif, got '" + std::string(value) + "'");
}

ExplorerUiMode parse_ui_mode(std::string_view value) {
    if (value == "inline") return ExplorerUiMode::inline_mode;
    if (value == "alternate" || value == "fullscreen" || value == "full") return ExplorerUiMode::alternate_screen;
    throw CliUsageError("--ui expects inline|alternate, got '" + std::string(value) + "'");
}

std::size_t edit_distance(std::string_view a, std::string_view b) {
    std::vector<std::size_t> previous(b.size() + 1), current(b.size() + 1);
    for (std::size_t j = 0; j <= b.size(); ++j) previous[j] = j;
    for (std::size_t i = 1; i <= a.size(); ++i) {
        current[0] = i;
        for (std::size_t j = 1; j <= b.size(); ++j) {
            const std::size_t cost = a[i - 1] == b[j - 1] ? 0 : 1;
            current[j] = std::min({previous[j] + 1, current[j - 1] + 1,
                                   previous[j - 1] + cost});
        }
        previous.swap(current);
    }
    return previous[b.size()];
}

const std::vector<std::string> &known_options() {
    static const std::vector<std::string> values = [] {
        std::vector<std::string> out;
        for (const auto &spec : option_specs()) {
            for (const auto &name : spec.names) out.push_back(name);
        }
        return out;
    }();
    return values;
}

std::string json_escape(std::string_view value) {
    std::ostringstream out;
    for (const char raw : value) {
        const auto c = static_cast<unsigned char>(raw);
        switch (c) {
            case '\\': out << "\\\\"; break;
            case '"': out << "\\\""; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (c < 0x20U) {
                    out << "\\u00" << std::hex << std::setw(2) << std::setfill('0')
                        << static_cast<unsigned int>(c) << std::dec << std::setfill(' ');
                } else {
                    out << static_cast<char>(c);
                }
        }
    }
    return out.str();
}

const char *option_group_name(OptionGroup group) {
    switch (group) {
        case OptionGroup::common: return "common";
        case OptionGroup::analysis: return "analysis";
        case OptionGroup::project: return "project";
        case OptionGroup::policy: return "policy";
        case OptionGroup::output: return "output";
        case OptionGroup::aliases: return "alias";
        case OptionGroup::dependency: return "dependency";
        case OptionGroup::scan: return "scan";
    }
    return "unknown";
}


std::vector<std::string> option_commands(const OptionSpec &spec) {
    const auto has = [&](std::string_view name) {
        return std::find(spec.names.begin(), spec.names.end(), std::string(name)) != spec.names.end();
    };
    const std::vector<std::string> scan_family{
        "scan", "oracle", "inspect", "brief", "evidence", "mission", "gate", "trace",
        "deps", "impact", "baseline", "guard", "sarif"};
    const std::vector<std::string> memory_family{
        "status", "audit", "gc", "compact", "graph", "changes", "query", "explore"};
    const std::vector<std::string> terminal_family{
        "scan", "oracle", "inspect", "brief", "mission", "gate", "status", "audit", "gc", "compact", "trace", "deps",
        "impact", "graph", "changes", "query", "explore", "baseline", "guard",
        "init", "verify", "doctor", "config"};
    const std::vector<std::string> structured_output_family{
        "scan", "oracle", "inspect", "brief", "mission", "gate", "status", "audit", "gc", "compact", "trace",
        "deps", "impact", "graph", "changes", "query", "baseline", "guard",
        "verify", "config"};

    if (spec.group == OptionGroup::common) {
        std::vector<std::string> all;
        for (const auto &command : command_specs()) all.push_back(command.name);
        return all;
    }
    if (spec.group == OptionGroup::analysis || spec.group == OptionGroup::scan) {
        if (has("--verify-incremental") || has("--oracle-warn")) return {"scan", "oracle"};
        return scan_family;
    }
    if (spec.group == OptionGroup::policy) {
        if (has("--strict")) return {"guard", "gate"};
        if (has("--retain")) return {"compact"};
        return {"baseline", "mission", "gc", "compact"};
    }
    if (spec.group == OptionGroup::project) {
        if (has("--memory")) return {"impact"};
        if (has("--force")) return {"config"};
        std::vector<std::string> out = scan_family;
        out.insert(out.end(), memory_family.begin(), memory_family.end());
        out.push_back("config");
        return out;
    }
    if (spec.group == OptionGroup::dependency) {
        if (has("--include-system") || has("--max-deps")) return {"deps"};
        if (has("--call-depth")) return {"impact", "changes"};
        if (has("--limit")) return {"query", "changes", "explore"};
    }
    if (spec.group == OptionGroup::output) {
        if (has("--format")) return structured_output_family;
        if (has("--quiet")) return {"scan", "oracle"};
        if (has("--animation")) return {"scan", "oracle"};
        if (has("--ui")) return {"explore"};
        if (has("--hyperlinks")) {
            auto out = terminal_family;
            out.erase(std::remove(out.begin(), out.end(), "explore"), out.end());
            out.erase(std::remove(out.begin(), out.end(), "doctor"), out.end());
            return out;
        }
        if (has("--width")) {
            auto out = terminal_family;
            out.erase(std::remove(out.begin(), out.end(), "explore"), out.end());
            return out;
        }
        return terminal_family;
    }
    if (spec.group == OptionGroup::aliases) {
        if (has("--json")) return structured_output_family;
        if (has("--no-animate")) return {"scan", "oracle"};
        if (has("--no-hyperlinks")) {
            auto out = terminal_family;
            out.erase(std::remove(out.begin(), out.end(), "explore"), out.end());
            out.erase(std::remove(out.begin(), out.end(), "doctor"), out.end());
            return out;
        }
        return terminal_family;
    }
    return {};
}

bool option_applies_to(const OptionSpec &spec, std::string_view command) {
    const auto commands = option_commands(spec);
    return std::find(commands.begin(), commands.end(), std::string(command)) != commands.end();
}

const OptionSpec *option_spec_for_name(std::string_view name) {
    for (const auto &spec : option_specs()) {
        if (std::find(spec.names.begin(), spec.names.end(), std::string(name)) != spec.names.end()) {
            return &spec;
        }
    }
    return nullptr;
}

void require_option_applicable(std::string_view raw_option, std::string_view command) {
    const auto equals = raw_option.find('=');
    const auto name = raw_option.substr(0, equals);
    const auto *spec = option_spec_for_name(name);
    if (!spec || option_applies_to(*spec, command)) return;
    throw CliUsageError(
        "option '" + std::string(name) + "' does not apply to `dryc " +
        std::string(command) + "`; run `dryc " + std::string(command) + " --help`");
}

std::string suggestion_for(std::string_view unknown) {
    std::size_t best = std::numeric_limits<std::size_t>::max();
    std::string candidate;
    for (const auto &option : known_options()) {
        const auto distance = edit_distance(unknown, option);
        if (distance < best) {
            best = distance;
            candidate = option;
        }
    }
    return best <= 3 ? candidate : std::string{};
}

bool command_needs_target(std::string_view command) {
    return command == "inspect" || command == "brief" || command == "evidence" || command == "trace";
}

bool valid_command(std::string_view command) {
    return std::any_of(command_specs().begin(), command_specs().end(),
                       [command](const CommandSpec &spec) { return spec.name == command; });
}

void heading(std::string_view title, std::string_view subtitle = {}) {
    std::cout << '\n' << accent(title);
    if (!subtitle.empty()) std::cout << faint("  /  ") << muted(subtitle);
    std::cout << "\n\n";
}

void option(std::string_view syntax, std::string_view description,
            std::string_view default_value = {}) {
    constexpr std::size_t column = 34;
    std::string left = "  " + std::string(syntax);
    std::cout << cyan(left);
    if (left.size() < column) std::cout << std::string(column - left.size(), ' ');
    else std::cout << '\n' << std::string(column, ' ');
    std::cout << description;
    if (!default_value.empty()) std::cout << faint("  [") << faint(default_value) << faint("]");
    std::cout << '\n';
}

void print_option_group(OptionGroup group) {
    for (const auto &spec : option_specs()) {
        if (spec.group == group) option(spec.syntax, spec.description, spec.default_value);
    }
}

void command_row(std::string_view command, std::string_view description) {
    constexpr std::size_t column = 22;
    std::string left = "  " + std::string(command);
    std::cout << green(left);
    if (left.size() < column) std::cout << std::string(column - left.size(), ' ');
    std::cout << description << '\n';
}

void example(std::string_view text, std::string_view note = {}) {
    std::cout << "  " << muted("$") << ' ' << text;
    if (!note.empty()) std::cout << faint("    # ") << faint(note);
    std::cout << '\n';
}

void print_global_options(bool exhaustive) {
    if (!exhaustive) {
        std::cout << section("COMMON OPTIONS") << '\n';
        print_option_group(OptionGroup::common);
        print_option_group(OptionGroup::analysis);
        option("--format <mode>", "Output: terminal | json | sarif where supported", "terminal");
        option("-q, --quiet", "Suppress non-essential human scan output");
        std::cout << '\n';
        return;
    }
    std::cout << section("COMMAND & DISCOVERY") << '\n';
    print_option_group(OptionGroup::common);
    std::cout << '\n' << section("ANALYSIS") << '\n';
    print_option_group(OptionGroup::analysis);
    std::cout << '\n' << section("PROJECT CONFIGURATION") << '\n';
    print_option_group(OptionGroup::project);
    std::cout << '\n' << section("POLICY & AUTHORITY") << '\n';
    print_option_group(OptionGroup::policy);
    std::cout << '\n' << section("OUTPUT & TERMINAL") << '\n';
    print_option_group(OptionGroup::output);
    std::cout << '\n' << section("COMPATIBILITY ALIASES") << '\n';
    print_option_group(OptionGroup::aliases);
    std::cout << '\n' << section("DEPENDENCY VIEW") << '\n';
    print_option_group(OptionGroup::dependency);
    std::cout << '\n';
}

void print_scan_tuning() {
    std::cout << section("SCAN TUNING") << '\n';
    print_option_group(OptionGroup::scan);
    std::cout << '\n';
}

void print_command_help(std::string_view command, bool exhaustive) {
    if (command == "scan") {
        heading("dryc scan", "observe, index, rank, remember");
        std::cout << "usage:  dryc scan [path] [options]\n\n";
        std::cout << "Scans C source, fuses clone evidence, updates project intelligence, and renders\n"
                     "the ranked compression surface. Presentation limits never alter regression truth.\n\n";
        print_global_options(exhaustive);
        print_scan_tuning();
        std::cout << section("EXAMPLES") << '\n';
        example("dryc scan .", "native Clang when available");
        example("dryc scan . --backend lexical --no-record");
        example("dryc scan . --max-findings 12 --token-gram 36");
        example("dryc scan . --format json > scan.json");
        std::cout << '\n';
        return;
    }
    if (command == "oracle") {
        heading("dryc oracle", "challenge incremental truth with a clean recomputation");
        std::cout << "usage:  dryc oracle [path] [options]\n\n"
                     "Runs transactional support maintenance, then independently reruns the project\n"
                     "through the global full-fusion reference path with disposable caches disabled.\n"
                     "Any canonical finding divergence fails closed unless --oracle-warn is requested.\n\n";
        option("--backend <mode>", "Analysis backend: auto | clang | lexical", "auto");
        option("--compdb <file|dir>", "Override compilation database discovery");
        option("--oracle-warn", "Print divergence but exit successfully; never use as an acceptance gate");
        option("--format json", "Emit dryc.incremental-oracle-run.v3");
        std::cout << "\n";
        return;
    }
    if (command == "inspect") {
        heading("dryc inspect", "see the code behind a finding");
        std::cout << "usage:  dryc inspect <id> [path] [options]\n\n";
        option("--format json", "Emit the bounded source inspection as JSON");
        option("--backend <mode>", "Analysis backend: auto | clang | lexical", "auto");
        option("--compdb <file|dir>", "Override compilation database discovery");
        option("--width <columns>", "Control side-by-side source layout");
        std::cout << '\n';
        return;
    }
    if (command == "deps") {
        heading("dryc deps", "see what each translation unit actually depends on");
        std::cout << "usage:  dryc deps [path] [options]\n\n";
        option("--format json", "Emit dryc.dependencies.v1");
        option("--backend clang", "Require compiler-observed dependencies", "auto");
        option("--compdb <file|dir>", "Override compilation database discovery");
        option("--exclude <name>", "Ignore a source directory name; repeatable");
        option("--include-system", "Show system headers as well as project headers");
        option("--max-deps <n>", "Maximum edges shown per translation unit", "30");
        std::cout << "\n";
        return;
    }
    if (command == "impact") {
        heading("dryc impact", "understand the blast radius before editing");
        std::cout << "usage:  dryc impact <file> [path] [options]\n\n";
        std::cout << "Uses compiler-observed dependencies plus semantic functions/findings to show which\n"
                     "translation units and responsibilities a source/header change can affect.\n\n";
        option("--format json", "Emit dryc.impact.v1");
        option("--backend clang", "Require native semantic dependency truth", "auto");
        option("--compdb <file|dir>", "Override compilation database discovery");
        option("--memory", "Use the last fresh persisted graph; do not reparse");
        std::cout << "\n";
        return;
    }
    if (command == "changes") {
        heading("dryc changes", "see exactly what project memory says must be reconsidered");
        std::cout << "usage:  dryc changes [path] [options]\n\n"
                     "Compares the current C/header tree with the last persisted graph and expands the\n"
                     "change frontier through compiler-observed dependencies and reverse calls.\n\n";
        option("--call-depth <n>", "Reverse-call expansion depth", "1");
        option("--limit <n>", "Maximum source changes rendered", "50");
        option("--format json", "Emit dryc.incremental-plan.v6");
        std::cout << '\n';
        return;
    }
    if (command == "query") {
        heading("dryc query", "ask project memory directly");
        std::cout << "usage:  dryc query <selector:term> [path] [options]\n\n"
                     "Selectors: file:, symbol:, finding:, calls:, called-by:, depends-on:, depended-by:.\n\n";
        option("--limit <n>", "Maximum rows per result class", "50");
        option("--format json", "Emit dryc.graph-query.v1");
        std::cout << "\n" << section("EXAMPLES") << '\n';
        example("dryc query symbol:parse .");
        example("dryc query called-by:emit_expr . --format json");
        example("dryc query depends-on:parser.h .");
        std::cout << '\n';
        return;
    }
    if (command == "explore") {
        heading("dryc explore", "interactive project-memory inspector");
        std::cout << "usage:  dryc explore [path] [options]\n\n"
                     "Opens a keyboard-driven finding browser over the persisted graph. Inline mode is\n"
                     "the default so terminal scrollback remains native; alternate screen is opt-in.\n\n";
        option("--ui inline|alternate", "Choose primary-buffer or alternate-screen viewport", "inline");
        option("--unicode <mode> / --ascii", "Control glyph rendering", "auto");
        option("--color <mode>", "Control truecolor rendering", "auto");
        option("--limit <n>", "Finding rows kept around the selection", "50");
        std::cout << '\n';
        return;
    }
    if (command == "mission") {
        heading("dryc mission", "supervise one bounded refactor");
        std::cout << "usage:\n"
                     "  dryc mission start <id> [path] [options]\n"
                     "  dryc mission status [path] [options]\n"
                     "  dryc mission gate [path] [options]\n"
                     "  dryc mission accept [path] --accept\n"
                     "  dryc mission abort [path]\n\n";
        std::cout << "The agent may start/status/gate. A GREEN gate does not self-accept; supervisor\n"
                     "authority is intentionally separate from agent authority.\n\n";
        option("--format json", "Machine-readable mission contracts and verdicts");
        option("--backend <mode>", "Analysis backend used to evaluate mission state", "auto");
        option("--compdb <file|dir>", "Override compilation database discovery");
        option("--accept", "Explicit supervisor ceremony for mission accept");
        std::cout << '\n';
        return;
    }
    if (command == "guard" || command == "gate") {
        heading(std::string("dryc ") + std::string(command),
                command == "gate" ? "verification + regression contract" : "regression contract");
        std::cout << "usage:  dryc " << command << " [path] [--strict] [options]\n\n";
        option("--strict", "Compression mission: reject any source LOC growth");
        option("--format json", "Machine-readable verdict");
        option("--backend <mode>", "Analysis backend", "auto");
        option("--compdb <file|dir>", "Override compilation database discovery");
        std::cout << '\n';
        return;
    }
    if (command == "brief" || command == "evidence" || command == "trace") {
        const std::string subtitle = command == "brief" ? "bounded instructions for an agent" :
                                     command == "evidence" ? "machine evidence for one finding" :
                                     "one finding across project history";
        heading(std::string("dryc ") + std::string(command), subtitle);
        std::cout << "usage:  dryc " << command << " <id> [path] [options]\n\n";
        if (command != "evidence") option("--format json", "Machine-readable output");
        option("--backend <mode>", "Analysis backend", "auto");
        option("--compdb <file|dir>", "Override compilation database discovery");
        std::cout << '\n';
        return;
    }
    if (command == "status") {
        heading("dryc status", "what dryc remembers about this project");
        std::cout << "usage:  dryc status [path] [--format json]\n\n";
        option("--format json", "Emit dryc.project-memory.v4");
        std::cout << '\n';
        return;
    }
    if (command == "baseline") {
        heading("dryc baseline", "accept supervisor-owned reference state");
        std::cout << "usage:  dryc baseline [path] --accept [options]\n\n";
        option("--accept", "Required explicit acceptance ceremony");
        option("--format json", "Emit the accepted run snapshot");
        option("--backend <mode>", "Analysis backend used to define the reference", "auto");
        option("--compdb <file|dir>", "Override compilation database discovery");
        std::cout << faint("Non-interactive acceptance additionally requires DRYC_ALLOW_BASELINE_WRITE=1.") << "\n\n";
        return;
    }
    if (command == "init") {
        heading("dryc init", "discover project verification");
        std::cout << "usage:  dryc init [path]\n\n"
                     "Discovers a CMake/Make verification contract and writes it under .dryc.\n\n";
        return;
    }
    if (command == "verify") {
        heading("dryc verify", "run build/test evidence");
        std::cout << "usage:  dryc verify [path] [--format json]\n\n";
        option("--format json", "Emit dryc.evidence.v1");
        std::cout << '\n';
        return;
    }
    if (command == "sarif") {
        heading("dryc sarif", "interchange with code-scanning systems");
        std::cout << "usage:  dryc sarif [path] [options]\n\n"
                     "Exports SARIF 2.1.0 findings with baseline state and partial fingerprints.\n\n";
        option("--backend <mode>", "Analysis backend", "auto");
        option("--compdb <file|dir>", "Override compilation database discovery");
        std::cout << '\n';
        return;
    }
    if (command == "graph") {
        heading("dryc graph", "inspect durable reverse project intelligence");
        std::cout << "usage:  dryc graph [path] [--format json]\n\n"
                     "Reads the last persisted project graph without reparsing. The graph contains\n"
                     "source identities, functions, reverse dependency/call topology, and findings.\n\n";
        option("--format json", "Emit dryc.project-graph.v6");
        std::cout << '\n';
        return;
    }
    if (command == "config") {
        heading("dryc config", "show or create project settings");
        std::cout << "usage:\n"
                     "  dryc config show [path] [--format json]\n"
                     "  dryc config init [path] [--force]\n\n"
                     "Settings use CLI > environment > project > defaults precedence. Verification\n"
                     "commands remain separate in .dryc/config.\n\n";
        option("--config <file>", "Use an explicit settings path");
        option("--no-config", "Ignore project settings for this invocation");
        option("--force", "Replace an existing settings file during config init");
        std::cout << '\n';
        return;
    }
    if (command == "completion") {
        heading("dryc completion", "generate shell completion from the option registry");
        std::cout << "usage:  dryc completion bash|zsh|fish|powershell\n\n"
                     "Completion words are generated from the same public option registry used by help.\n\n";
        example("dryc completion zsh > ~/.zfunc/_dryc");
        return;
    }
    if (command == "audit") {
        heading("dryc audit", "prove transaction-store integrity before trusting or pruning it");
        std::cout << "usage:  dryc audit [path] [options]\n\n";
        option("--format json", "Emit dryc.transaction-audit.v2");
        std::cout << '\n';
        return;
    }
    if (command == "gc") {
        heading("dryc gc", "remove only generations proven unreachable from every valid manifest");
        std::cout << "usage:  dryc gc [path] [--accept] [options]\n\n";
        option("--accept", "Actually remove proven-unreachable generations; without it this is a preview");
        option("--format json", "Emit dryc.transaction-gc.v2");
        std::cout << '\n';
        return;
    }
    if (command == "compact") {
        heading("dryc compact", "apply an explicit transaction-history retention boundary");
        std::cout << "usage:  dryc compact [path] [--retain <n>] [--accept] [options]\n\n";
        option("--retain <n>", "Override configured newest parent-linked manifests to retain");
        option("--accept", "Apply manifest pruning and then garbage-collect newly unreachable generations");
        option("--format json", "Emit dryc.transaction-compaction.v2");
        std::cout << '\n';
        return;
    }
    if (command == "doctor") {
        heading("dryc doctor", "capabilities and terminal environment");
        std::cout << "usage:  dryc doctor\n\n"
                     "Shows terminal features and whether the native Clang semantic backend is compiled in.\n\n";
        return;
    }

    heading(std::string("dryc ") + std::string(command));
    std::cout << "Run " << cyan("dryc --help-all") << " for the exhaustive option reference.\n\n";
}

} // namespace

const char *output_mode_name(OutputMode mode) {
    switch (mode) {
        case OutputMode::terminal: return "terminal";
        case OutputMode::json: return "json";
        case OutputMode::sarif: return "sarif";
    }
    return "terminal";
}

const char *feature_mode_name(FeatureMode mode) {
    switch (mode) {
        case FeatureMode::automatic: return "auto";
        case FeatureMode::always: return "always";
        case FeatureMode::never: return "never";
    }
    return "auto";
}

void print_version() {
    std::cout << "dryc " << kVersion << "\n";
}

void print_help(const std::optional<std::string> &command, bool exhaustive) {
    if (command && *command != "help") {
        print_command_help(*command, exhaustive);
        return;
    }

    heading("dryc", "semantic source compression for C");
    std::cout << "Make C codebases smaller without making them mean less.\n"
                 "Observe duplication, preserve evidence, supervise refactors, and stop regressions.\n\n";
    workflow_ribbon();
    std::cout << "usage:  dryc <command> [path] [options]\n"
                 "        dryc help <command>\n\n";

    std::cout << section("CORE WORKFLOW") << '\n';
    command_row("scan", "map clone pressure and ranked reduction opportunities");
    command_row("oracle", "prove cached/incremental findings equal a clean recomputation");
    command_row("inspect <id>", "compare the actual source behind one finding");
    command_row("brief <id>", "produce a bounded mission brief for an LLM");
    command_row("evidence <id>", "emit the finding evidence bundle");
    command_row("mission ...", "supervise one authorized refactor end-to-end");
    command_row("gate", "require build/tests + regression policy");
    std::cout << '\n';

    std::cout << section("PROJECT MEMORY") << '\n';
    command_row("status", "show cache/history/baseline/mission memory");
    command_row("audit", "prove transaction-store integrity and reachability");
    command_row("gc", "preview/remove proven-unreachable immutable generations");
    command_row("compact", "retain an explicit number of transaction-history roots");
    command_row("trace <id>", "show one finding across runs");
    command_row("deps", "show the compiler-observed TU/header dependency graph");
    command_row("impact <file>", "show the semantic blast radius of changing a file");
    command_row("graph", "inspect the persisted reverse semantic graph");
    command_row("changes", "map current edits onto the semantic recomputation frontier");
    command_row("query", "query files, symbols, calls, dependencies, and findings");
    command_row("explore", "open the interactive project-memory inspector");
    command_row("baseline", "accept a supervisor-owned reference state");
    command_row("guard", "check source/clone pressure against accepted history");
    std::cout << '\n';

    std::cout << section("INTERCHANGE & SETUP") << '\n';
    command_row("sarif", "export SARIF 2.1.0");
    command_row("init", "discover a project verification contract");
    command_row("verify", "run configured build/test evidence");
    command_row("config", "show/init project settings and precedence");
    command_row("completion", "generate bash/zsh/fish/PowerShell completion");
    command_row("doctor", "show terminal + native-Clang capabilities");
    std::cout << '\n';

    print_global_options(exhaustive);
    if (exhaustive) {
        std::cout << faint("  Options are command-scoped. Irrelevant flags are rejected; use `dryc <command> --help` or --help-json for exact applicability.") << "\n\n";
        print_scan_tuning();
        std::cout << section("ENVIRONMENT") << '\n';
        option("NO_COLOR", "Disable color when --color=auto");
        for (const auto &env : configuration_environment_specs()) {
            option(env.name, env.description);
        }
        option("DRYC_ALLOW_BASELINE_WRITE=1", "Authorize non-interactive baseline acceptance");
        option("DRYC_ALLOW_MISSION_ACCEPT=1", "Authorize non-interactive mission acceptance");
        std::cout << '\n';

        std::cout << section("EXIT STATUS") << '\n';
        option("0", "Command succeeded / contract holds");
        option("1", "Runtime or analysis error");
        option("2", "Usage error");
        option("3", "Guard rejected regression");
        option("4", "Verification contract is not configured");
        option("5", "Build/test verification failed");
        option("6", "Combined gate held the patch");
        option("8", "Mission gate held the patch");
        option("9", "Incremental oracle divergence");
        std::cout << '\n';
    }

    std::cout << section("EXAMPLES") << '\n';
    example("dryc scan .");
    example("dryc oracle . --backend lexical");
    example("dryc inspect 1 .");
    example("dryc mission start 1 . --format json");
    example("dryc mission gate . --format json");
    example("dryc gate . --strict");
    example("dryc graph . --format json");
    example("dryc impact include/parser.h . --memory");
    example("dryc config show . --format json");
    example("dryc completion zsh > ~/.zfunc/_dryc");
    example("dryc scan . --backend clang --compdb build --max-findings 20");
    std::cout << '\n';

    std::cout << section("DISCOVER") << '\n';
    std::cout << "  " << muted("human") << "  dryc <command> --help   "
              << faint("| ") << "dryc --help-all\n";
    std::cout << "  " << muted("agent") << "  dryc <command> --help-json\n\n";
}

CliParseResult parse_cli(int argc, char **argv) {
    CliParseResult result;
    CliOptions &args = result.options;
    int i = 1;

    if (i < argc) {
        const std::string_view first = argv[i];
        if (first == "--version" || first == "-V") {
            print_version();
            result.exit_early = true;
            return result;
        }
        if (first == "--help-all") {
            print_help(std::nullopt, true);
            result.exit_early = true;
            return result;
        }
        if (first == "--help-json") {
            std::cout << cli_manifest_json() << '\n';
            result.exit_early = true;
            return result;
        }
        if (first == "--help" || first == "-h") {
            print_help();
            result.exit_early = true;
            return result;
        }
        if (!first.empty() && first.front() != '-') {
            args.command = std::string(first);
            ++i;
        }
    }

    if (!valid_command(args.command)) {
        throw CliUsageError("unknown command '" + args.command + "'; run `dryc --help`");
    }

    if (args.command == "help") {
        std::optional<std::string> topic;
        if (i < argc) topic = std::string(argv[i++]);
        print_help(topic, false);
        result.exit_early = true;
        return result;
    }

    if (i < argc) {
        const std::string_view next = argv[i];
        if (next == "--help" || next == "-h" || next == "--help-all" || next == "--help-json") {
            if (next == "--help-json") std::cout << cli_manifest_json(args.command) << '\n';
            else print_help(args.command, next == "--help-all");
            result.exit_early = true;
            return result;
        }
    }

    if (args.command == "mission") {
        if (i >= argc) {
            print_command_help("mission", false);
            result.exit_early = true;
            result.exit_code = 2;
            return result;
        }
        args.mission_action = argv[i++];
        if (args.mission_action == "start") {
            if (i >= argc) throw CliUsageError("mission start requires a finding id");
            args.target_id = parse_size(argv[i++], "finding id", 1);
        } else if (args.mission_action != "status" && args.mission_action != "gate" &&
                   args.mission_action != "accept" && args.mission_action != "abort") {
            throw CliUsageError("unknown mission action '" + args.mission_action + "'");
        }
    } else if (args.command == "config") {
        args.config_action = i < argc && argv[i][0] != '-' ? argv[i++] : "show";
        if (args.config_action != "show" && args.config_action != "init") {
            throw CliUsageError("unknown config action '" + args.config_action + "'; use show|init");
        }
    } else if (args.command == "completion") {
        if (i >= argc) throw CliUsageError("completion requires bash|zsh|fish|powershell");
        args.completion_shell = argv[i++];
        if (args.completion_shell != "bash" && args.completion_shell != "zsh" &&
            args.completion_shell != "fish" && args.completion_shell != "powershell") {
            throw CliUsageError("completion expects bash|zsh|fish|powershell");
        }
    } else if (command_needs_target(args.command)) {
        if (i >= argc) throw CliUsageError(args.command + " requires a finding id");
        args.target_id = parse_size(argv[i++], "finding id", 1);
    } else if (args.command == "impact") {
        if (i >= argc) throw CliUsageError("impact requires a source/header path");
        args.impact_file = argv[i++];
    } else if (args.command == "query") {
        if (i >= argc) throw CliUsageError("query requires selector:term");
        args.query_expression = argv[i++];
    }

    const auto need_value = [&](std::string_view flag) -> std::string {
        if (++i >= argc) throw CliUsageError(std::string(flag) + " requires a value");
        return argv[i];
    };
    bool path_seen = false;
    const auto mark = [&](std::string_view key) {
        const std::string value(key);
        if (std::find(args.explicit_options.begin(), args.explicit_options.end(), value) ==
            args.explicit_options.end()) args.explicit_options.push_back(value);
    };

    for (; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_help(args.command, false);
            result.exit_early = true;
            return result;
        }
        if (arg == "--help-all") {
            print_help(args.command, true);
            result.exit_early = true;
            return result;
        }
        if (arg == "--help-json") {
            std::cout << cli_manifest_json(args.command) << '\n';
            result.exit_early = true;
            return result;
        }
        if (arg == "--version" || arg == "-V") {
            print_version();
            result.exit_early = true;
            return result;
        }
        if (!arg.empty() && arg.front() == '-') require_option_applicable(arg, args.command);
        if (arg == "--json") { args.output = OutputMode::json; mark("format"); }
        else if (arg == "--strict") { args.strict = true; mark("strict"); }
        else if (arg == "--record") { args.record = true; mark("record"); }
        else if (arg == "--no-record") { args.record = false; mark("record"); }
        else if (arg == "--verify-incremental") { args.verify_incremental = true; mark("verify_incremental"); }
        else if (arg == "--oracle-warn") { args.oracle_fail_closed = false; mark("oracle_fail_closed"); }
        else if (arg == "--cache") { args.cache = true; mark("cache"); }
        else if (arg == "--no-cache") { args.cache = false; mark("cache"); }
        else if (arg == "--token-index") { args.token_index = true; mark("token_index"); }
        else if (arg == "--no-token-index") { args.token_index = false; mark("token_index"); }
        else if (arg == "--exact-only") {
            args.backend = BackendPreference::lexical;
            args.token_index = false;
            mark("backend");
            mark("token_index");
        }
        else if (arg == "--all-findings") { args.max_findings = std::numeric_limits<std::size_t>::max(); mark("max_findings"); }
        else if (arg == "--accept") { args.accept = true; mark("accept"); }
        else if (arg == "--retain") { args.retain_transactions = parse_size(need_value(arg), arg, 1); mark("retain_transactions"); }
        else if (arg == "--quiet" || arg == "-q") { args.quiet = true; mark("quiet"); }
        else if (arg == "--no-color") { args.color = FeatureMode::never; mark("color"); }
        else if (arg == "--no-animate") { args.animation = FeatureMode::never; mark("animation"); }
        else if (arg == "--no-hyperlinks") { args.hyperlinks = FeatureMode::never; mark("hyperlinks"); }
        else if (arg == "--ascii") { args.unicode = FeatureMode::never; mark("unicode"); }
        else if (arg == "--plain") {
            args.color = FeatureMode::never;
            args.animation = FeatureMode::never;
            args.hyperlinks = FeatureMode::never;
            args.unicode = FeatureMode::never;
            mark("color"); mark("animation"); mark("hyperlinks"); mark("unicode");
        }
        else if (arg == "--backend") { args.backend = parse_backend(need_value(arg)); mark("backend"); }
        else if (arg.rfind("--backend=", 0) == 0) { args.backend = parse_backend(arg.substr(10)); mark("backend"); }
        else if (arg == "--format") { args.output = parse_output(need_value(arg)); mark("format"); }
        else if (arg.rfind("--format=", 0) == 0) { args.output = parse_output(arg.substr(9)); mark("format"); }
        else if (arg == "--compdb" || arg == "-p") { args.compilation_database = need_value(arg); mark("compdb"); }
        else if (arg.rfind("--compdb=", 0) == 0) { args.compilation_database = arg.substr(9); mark("compdb"); }
        else if (arg == "--color") { args.color = parse_feature_mode(need_value(arg), arg); mark("color"); }
        else if (arg == "--animation") { args.animation = parse_feature_mode(need_value(arg), arg); mark("animation"); }
        else if (arg == "--hyperlinks") { args.hyperlinks = parse_feature_mode(need_value(arg), arg); mark("hyperlinks"); }
        else if (arg == "--unicode") { args.unicode = parse_feature_mode(need_value(arg), arg); mark("unicode"); }
        else if (arg == "--ui") { args.ui_mode = parse_ui_mode(need_value(arg)); mark("ui"); }
        else if (arg == "--width") { args.width = parse_size(need_value(arg), arg, 40); mark("width"); }
        else if (arg == "--window-lines") { args.window_lines = parse_size(need_value(arg), arg, 1); mark("window_lines"); }
        else if (arg == "--min-nonblank-lines") { args.minimum_nonblank_lines = parse_size(need_value(arg), arg, 1); mark("min_nonblank_lines"); }
        else if (arg == "--max-findings") { args.max_findings = parse_size(need_value(arg), arg); mark("max_findings"); }
        else if (arg == "--token-gram") { args.token_gram = parse_size(need_value(arg), arg, 4); mark("token_gram"); }
        else if (arg == "--token-winnow") { args.token_winnow = parse_size(need_value(arg), arg, 1); mark("token_winnow"); }
        else if (arg == "--token-min-lines") { args.token_min_lines = parse_size(need_value(arg), arg, 1); mark("token_min_lines"); }
        else if (arg == "--token-min-tokens") { args.token_min_tokens = parse_size(need_value(arg), arg, 4); mark("token_min_tokens"); }
        else if (arg == "--token-max-frequency") { args.token_max_frequency = parse_size(need_value(arg), arg, 2); mark("token_max_frequency"); }
        else if (arg == "--token-max-candidates") { args.token_max_candidates = parse_size(need_value(arg), arg, 1); mark("token_max_candidates"); }
        else if (arg == "--exclude") { args.excluded_directories.push_back(need_value(arg)); mark("exclude"); }
        else if (arg == "--include-system") { args.include_system_dependencies = true; mark("include_system"); }
        else if (arg == "--max-deps") { args.max_dependencies = parse_size(need_value(arg), arg, 1); mark("max_deps"); }
        else if (arg == "--call-depth") { args.call_depth = parse_size(need_value(arg), arg); mark("call_depth"); }
        else if (arg == "--limit") { args.result_limit = parse_size(need_value(arg), arg, 1); mark("limit"); }
        else if (arg == "--config") { args.config_file = need_value(arg); args.use_project_config = true; mark("config"); }
        else if (arg.rfind("--config=", 0) == 0) { args.config_file = arg.substr(9); args.use_project_config = true; mark("config"); }
        else if (arg == "--no-config") { args.use_project_config = false; mark("config"); }
        else if (arg == "--force") { args.force = true; mark("force"); }
        else if (arg == "--memory") { args.memory_only = true; mark("memory"); }
        else if (!arg.empty() && arg.front() == '-') {
            const auto suggestion = suggestion_for(arg);
            std::string message = "unknown option '" + arg + "'";
            if (!suggestion.empty()) message += "; did you mean '" + suggestion + "'?";
            message += " Run `dryc " + args.command + " --help`.";
            throw CliUsageError(message);
        } else {
            if (path_seen) {
                throw CliUsageError("multiple project paths provided; use one [path]");
            }
            args.path = arg;
            path_seen = true;
        }
    }

    if (args.command == "oracle") {
        args.verify_incremental = true;
        mark("verify_incremental");
    }

    if (args.minimum_nonblank_lines > args.window_lines) {
        throw CliUsageError("--min-nonblank-lines cannot exceed --window-lines");
    }
    if (args.output == OutputMode::sarif && args.command != "scan" && args.command != "sarif") {
        throw CliUsageError("--format sarif is supported by scan/sarif; use --format json for this command");
    }
    if (args.memory_only && args.command != "impact") {
        throw CliUsageError("--memory is currently supported by `dryc impact`");
    }
    if (args.force && !(args.command == "config" && args.config_action == "init")) {
        throw CliUsageError("--force is currently supported by `dryc config init`");
    }
    return result;
}

bool cli_option_was_explicit(const CliOptions &options, std::string_view canonical) {
    return std::find(options.explicit_options.begin(), options.explicit_options.end(),
                     std::string(canonical)) != options.explicit_options.end();
}

std::string cli_manifest_json(const std::optional<std::string> &command) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"dryc.cli.v5\",\n  \"version\":\"" << kVersion << "\",\n";
    if (command) out << "  \"focus\":\"" << json_escape(*command) << "\",\n";
    else out << "  \"focus\":null,\n";
    out << "  \"commands\":[\n";
    bool first_command = true;
    for (const auto &spec : command_specs()) {
        if (command && spec.name != *command) continue;
        if (!first_command) out << ",\n";
        first_command = false;
        out << "    {\"name\":\"" << json_escape(spec.name)
            << "\",\"usage\":\"" << json_escape(spec.usage)
            << "\",\"description\":\"" << json_escape(spec.description)
            << "\",\"group\":\"" << json_escape(spec.group) << "\"}";
    }
    out << "\n  ],\n"
           "  \"command_actions\":{\"mission\":[\"start\",\"status\",\"gate\",\"accept\",\"abort\"],"
           "\"config\":[\"show\",\"init\"],\"completion\":[\"bash\",\"zsh\",\"fish\",\"powershell\"]},\n"
           "  \"value_domains\":{\"backend\":[\"auto\",\"clang\",\"lexical\"],"
           "\"format\":[\"terminal\",\"json\",\"sarif\"],"
           "\"feature_mode\":[\"auto\",\"always\",\"never\"],"
           "\"ui\":[\"inline\",\"alternate\"]},\n"
           "  \"options\":[\n";
    bool first_option = true;
    for (const auto &spec : option_specs()) {
        if (command && !option_applies_to(spec, *command)) continue;
        if (!first_option) out << ",\n";
        first_option = false;
        out << "    {\"group\":\"" << option_group_name(spec.group)
            << "\",\"syntax\":\"" << json_escape(spec.syntax)
            << "\",\"description\":\"" << json_escape(spec.description)
            << "\",\"default\":";
        if (spec.default_value.empty()) out << "null";
        else out << "\"" << json_escape(spec.default_value) << "\"";
        out << ",\"names\":[";
        for (std::size_t i = 0; i < spec.names.size(); ++i) {
            if (i != 0) out << ',';
            out << "\"" << json_escape(spec.names[i]) << "\"";
        }
        out << "],\"commands\":[";
        const auto commands = option_commands(spec);
        for (std::size_t i = 0; i < commands.size(); ++i) {
            if (i) out << ',';
            out << "\"" << json_escape(commands[i]) << "\"";
        }
        out << "]}";
    }
    out << "\n  ],\n  \"environment\":[";
    bool first_environment = true;
    const auto emit_environment = [&](std::string_view name, std::string_view description) {
        if (!first_environment) out << ',';
        first_environment = false;
        out << "{\"name\":\"" << json_escape(name) << "\",\"description\":\""
            << json_escape(description) << "\"}";
    };
    emit_environment("NO_COLOR", "Disable color when color mode is auto");
    for (const auto &env : configuration_environment_specs()) emit_environment(env.name, env.description);
    emit_environment("DRYC_ALLOW_BASELINE_WRITE", "Set to 1 to authorize non-interactive baseline acceptance");
    emit_environment("DRYC_ALLOW_MISSION_ACCEPT", "Set to 1 to authorize non-interactive mission acceptance");
    out << "],\n  \"precedence\":\"CLI > environment > project > defaults\",\n"
           "  \"exit_status\":{\"success\":0,\"runtime_error\":1,\"usage_error\":2,\"guard_hold\":3,\"unconfigured\":4,\"verification_failed\":5,\"gate_hold\":6,\"mission_hold\":8}\n}";
    return out.str();
}

std::string completion_script(std::string_view shell) {
    std::vector<std::string> commands;
    for (const auto &command : command_specs()) {
        if (command.name != "help") commands.push_back(command.name);
    }

    const auto options_for = [](std::string_view command) {
        std::vector<std::string> values;
        for (const auto &spec : option_specs()) {
            if (!option_applies_to(spec, command)) continue;
            for (const auto &name : spec.names) {
                if (name.rfind("--", 0) == 0) values.push_back(name);
            }
        }
        std::sort(values.begin(), values.end());
        values.erase(std::unique(values.begin(), values.end()), values.end());
        return values;
    };
    const auto join_words = [](const std::vector<std::string> &values) {
        std::ostringstream words;
        for (const auto &value : values) words << value << ' ';
        return words.str();
    };
    const auto actions_for = [](std::string_view command) -> std::vector<std::string> {
        if (command == "mission") return {"start", "status", "gate", "accept", "abort"};
        if (command == "config") return {"show", "init"};
        if (command == "completion") return {"bash", "zsh", "fish", "powershell"};
        return {};
    };

    std::ostringstream out;
    if (shell == "bash") {
        out << "_dryc_complete() {\n"
               "  local cur=${COMP_WORDS[COMP_CWORD]}\n"
               "  local cmd=${COMP_WORDS[1]}\n"
               "  local words=''\n"
               "  if [[ $COMP_CWORD -eq 1 ]]; then\n"
               "    words='" << join_words(commands) << "--help --help-all --help-json --version'\n"
               "  else\n"
               "    case \"$cmd\" in\n";
        for (const auto &command : commands) {
            out << "      " << command << ") words='" << join_words(options_for(command));
            const auto actions = actions_for(command);
            for (const auto &action : actions) out << action << ' ';
            out << "' ;;\n";
        }
        out << "      *) words='" << join_words(commands) << "' ;;\n"
               "    esac\n"
               "  fi\n"
               "  if [[ $cur == -* || $COMP_CWORD -le 2 ]]; then\n"
               "    COMPREPLY=( $(compgen -W \"$words\" -- \"$cur\") )\n"
               "  else\n"
               "    COMPREPLY=( $(compgen -f -- \"$cur\") )\n"
               "  fi\n"
               "}\n"
               "complete -F _dryc_complete dryc\n";
    } else if (shell == "zsh") {
        out << "#compdef dryc\n\n"
               "local -a dryc_commands\n"
               "dryc_commands=(\n";
        for (const auto &spec : command_specs()) {
            if (spec.name == "help") continue;
            out << "  '" << spec.name << ':' << spec.description << "'\n";
        }
        out << ")\n\n"
               "if (( CURRENT == 2 )); then\n"
               "  _describe 'dryc command' dryc_commands\n"
               "  return\n"
               "fi\n\n"
               "case $words[2] in\n";
        for (const auto &command : commands) {
            out << "  " << command << ") _values 'dryc " << command << " option'";
            const auto actions = actions_for(command);
            for (const auto &action : actions) out << " '" << action << "'";
            for (const auto &option : options_for(command)) out << " '" << option << "'";
            out << ";;\n";
        }
        out << "esac\n";
    } else if (shell == "fish") {
        std::ostringstream all_commands;
        for (const auto &command : commands) all_commands << command << ' ';
        for (const auto &spec : command_specs()) {
            if (spec.name == "help") continue;
            out << "complete -c dryc -f -n 'not __fish_seen_subcommand_from " << all_commands.str()
                << "' -a '" << spec.name << "' -d '" << spec.description << "'\n";
        }
        for (const auto &command : commands) {
            for (const auto &action : actions_for(command)) {
                out << "complete -c dryc -f -n '__fish_seen_subcommand_from " << command
                    << "' -a '" << action << "'\n";
            }
            for (const auto &option : options_for(command)) {
                out << "complete -c dryc -n '__fish_seen_subcommand_from " << command
                    << "' -l " << option.substr(2) << "\n";
            }
        }
    } else if (shell == "powershell") {
        out << "Register-ArgumentCompleter -Native -CommandName dryc -ScriptBlock {\n"
               "  param($wordToComplete, $commandAst, $cursorPosition)\n"
               "  $tokens = @($commandAst.CommandElements | ForEach-Object { $_.Extent.Text })\n"
               "  $command = if ($tokens.Count -gt 1) { $tokens[1] } else { '' }\n"
               "  $words = @()\n"
               "  if ($tokens.Count -le 2) {\n"
               "    $words += @(";
        for (std::size_t i = 0; i < commands.size(); ++i) {
            if (i) out << ',';
            out << "'" << commands[i] << "'";
        }
        out << ",'--help','--help-all','--help-json','--version')\n"
               "  } else {\n"
               "    switch ($command) {\n";
        for (const auto &command : commands) {
            out << "      '" << command << "' { $words += @(";
            bool first = true;
            for (const auto &action : actions_for(command)) {
                if (!first) out << ',';
                out << "'" << action << "'";
                first = false;
            }
            for (const auto &option : options_for(command)) {
                if (!first) out << ',';
                out << "'" << option << "'";
                first = false;
            }
            out << ") }\n";
        }
        out << "    }\n"
               "  }\n"
               "  $words | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n"
               "    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n"
               "  }\n"
               "}\n";
    } else {
        throw CliUsageError("completion expects bash|zsh|fish|powershell");
    }
    return out.str();
}

} // namespace dryc
