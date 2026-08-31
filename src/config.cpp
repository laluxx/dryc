#include "dryc/config.hpp"

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string_view>

namespace dryc {
namespace {

std::filesystem::path project_root(const std::filesystem::path &path) {
    std::error_code ec;
    const auto input = std::filesystem::is_regular_file(path, ec) ? path.parent_path() : path;
    auto value = std::filesystem::weakly_canonical(input, ec);
    if (!ec) return value;
    value = std::filesystem::absolute(input, ec);
    return ec ? input.lexically_normal() : value.lexically_normal();
}

std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

bool parse_bool(std::string_view value, std::string_view key) {
    if (value == "1" || value == "true" || value == "yes" || value == "on") return true;
    if (value == "0" || value == "false" || value == "no" || value == "off") return false;
    throw CliUsageError(std::string(key) + " expects true|false, got '" + std::string(value) + "'");
}

std::size_t parse_size_value(std::string_view value, std::string_view key, std::size_t minimum = 0) {
    std::size_t consumed = 0;
    try {
        const unsigned long long parsed = std::stoull(std::string(value), &consumed);
        if (consumed != value.size() || parsed > std::numeric_limits<std::size_t>::max()) {
            throw CliUsageError(std::string(key) + " is out of range");
        }
        const auto result = static_cast<std::size_t>(parsed);
        if (result < minimum) throw CliUsageError(std::string(key) + " must be >= " + std::to_string(minimum));
        return result;
    } catch (const std::invalid_argument &) {
        throw CliUsageError(std::string(key) + " expects an integer, got '" + std::string(value) + "'");
    } catch (const std::out_of_range &) {
        throw CliUsageError(std::string(key) + " is out of range");
    }
}

BackendPreference parse_backend_value(std::string_view value) {
    if (value == "auto") return BackendPreference::automatic;
    if (value == "clang") return BackendPreference::clang;
    if (value == "lexical") return BackendPreference::lexical;
    throw CliUsageError("backend expects auto|clang|lexical, got '" + std::string(value) + "'");
}

FeatureMode parse_feature_value(std::string_view value, std::string_view key) {
    if (value == "auto") return FeatureMode::automatic;
    if (value == "always" || value == "on") return FeatureMode::always;
    if (value == "never" || value == "off") return FeatureMode::never;
    throw CliUsageError(std::string(key) + " expects auto|always|never, got '" + std::string(value) + "'");
}

std::string backend_text(BackendPreference value) {
    switch (value) {
        case BackendPreference::automatic: return "auto";
        case BackendPreference::clang: return "clang";
        case BackendPreference::lexical: return "lexical";
    }
    return "auto";
}

std::string feature_text(FeatureMode value) {
    return feature_mode_name(value);
}

ExplorerUiMode parse_ui_value(std::string_view value) {
    if (value == "inline") return ExplorerUiMode::inline_mode;
    if (value == "alternate") return ExplorerUiMode::alternate_screen;
    throw CliUsageError("ui expects inline|alternate, got '" + std::string(value) + "'");
}

std::string ui_text(ExplorerUiMode value) {
    return value == ExplorerUiMode::alternate_screen ? "alternate" : "inline";
}

std::string bool_text(bool value) { return value ? "true" : "false"; }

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

void remember(EffectiveConfiguration &configuration,
              std::string key, std::string value, std::string source) {
    auto it = std::find_if(configuration.origins.begin(), configuration.origins.end(),
        [&](const ConfigurationOrigin &origin) { return origin.key == key; });
    if (it == configuration.origins.end()) {
        configuration.origins.push_back({std::move(key), std::move(value), std::move(source)});
    } else {
        it->value = std::move(value);
        it->source = std::move(source);
    }
}

void apply_key(CliOptions &options,
               EffectiveConfiguration &configuration,
               std::string_view key,
               std::string_view value,
               std::string_view source) {
    if (cli_option_was_explicit(options, key)) return;
    const std::string source_text(source);
    const std::string value_text(value);
    if (key == "backend") options.backend = parse_backend_value(value);
    else if (key == "cache") options.cache = parse_bool(value, key);
    else if (key == "record") options.record = parse_bool(value, key);
    else if (key == "verify_incremental") options.verify_incremental = parse_bool(value, key);
    else if (key == "oracle_fail_closed") options.oracle_fail_closed = parse_bool(value, key);
    else if (key == "token_index") options.token_index = parse_bool(value, key);
    else if (key == "window_lines") options.window_lines = parse_size_value(value, key, 1);
    else if (key == "min_nonblank_lines") options.minimum_nonblank_lines = parse_size_value(value, key, 1);
    else if (key == "max_findings") options.max_findings = parse_size_value(value, key);
    else if (key == "token_gram") options.token_gram = parse_size_value(value, key, 4);
    else if (key == "token_winnow") options.token_winnow = parse_size_value(value, key, 1);
    else if (key == "token_min_lines") options.token_min_lines = parse_size_value(value, key, 1);
    else if (key == "token_min_tokens") options.token_min_tokens = parse_size_value(value, key, 4);
    else if (key == "token_max_frequency") options.token_max_frequency = parse_size_value(value, key, 2);
    else if (key == "token_max_candidates") options.token_max_candidates = parse_size_value(value, key, 1);
    else if (key == "compdb") options.compilation_database = value_text;
    else if (key == "color") options.color = parse_feature_value(value, key);
    else if (key == "animation") options.animation = parse_feature_value(value, key);
    else if (key == "hyperlinks") options.hyperlinks = parse_feature_value(value, key);
    else if (key == "unicode") options.unicode = parse_feature_value(value, key);
    else if (key == "ui") options.ui_mode = parse_ui_value(value);
    else if (key == "width") options.width = parse_size_value(value, key, 40);
    else if (key == "include_system") options.include_system_dependencies = parse_bool(value, key);
    else if (key == "max_deps") options.max_dependencies = parse_size_value(value, key, 1);
    else if (key == "call_depth") options.call_depth = parse_size_value(value, key);
    else if (key == "limit") options.result_limit = parse_size_value(value, key, 1);
    else if (key == "retain_transactions") options.retain_transactions = parse_size_value(value, key, 1);
    else return;
    remember(configuration, std::string(key), value_text, source_text);
}

void apply_exclude(CliOptions &options, EffectiveConfiguration &configuration,
                   std::string_view value, std::string_view source) {
    if (cli_option_was_explicit(options, "exclude")) return;
    const std::string item = trim(std::string(value));
    if (item.empty()) return;
    if (std::find(options.excluded_directories.begin(), options.excluded_directories.end(), item) ==
        options.excluded_directories.end()) options.excluded_directories.push_back(item);
    remember(configuration, "exclude", "[" + std::to_string(options.excluded_directories.size()) + " entries]",
             std::string(source));
}

std::map<std::string, std::string> read_settings(const std::filesystem::path &path,
                                                 std::vector<std::string> &excludes) {
    std::map<std::string, std::string> values;
    std::ifstream in(path);
    if (!in) return values;
    std::string line;
    while (std::getline(in, line)) {
        line = trim(std::move(line));
        if (line.empty() || line.front() == '#') continue;
        const auto equals = line.find('=');
        if (equals == std::string::npos) continue;
        std::string key = trim(line.substr(0, equals));
        std::string value = trim(line.substr(equals + 1));
        if (key == "exclude" || key == "exclude+") excludes.push_back(std::move(value));
        else if (!key.empty()) values[std::move(key)] = std::move(value);
    }
    return values;
}

const char *env_value(const char *name) {
    const char *value = std::getenv(name);
    return value && *value ? value : nullptr;
}

void seed_defaults(const CliOptions &options, EffectiveConfiguration &configuration) {
    remember(configuration, "backend", backend_text(options.backend), "default");
    remember(configuration, "cache", bool_text(options.cache), "default");
    remember(configuration, "record", bool_text(options.record), "default");
    remember(configuration, "verify_incremental", bool_text(options.verify_incremental), "default");
    remember(configuration, "oracle_fail_closed", bool_text(options.oracle_fail_closed), "default");
    remember(configuration, "token_index", bool_text(options.token_index), "default");
    remember(configuration, "window_lines", std::to_string(options.window_lines), "default");
    remember(configuration, "min_nonblank_lines", std::to_string(options.minimum_nonblank_lines), "default");
    remember(configuration, "max_findings", std::to_string(options.max_findings), "default");
    remember(configuration, "token_gram", std::to_string(options.token_gram), "default");
    remember(configuration, "token_winnow", std::to_string(options.token_winnow), "default");
    remember(configuration, "token_min_lines", std::to_string(options.token_min_lines), "default");
    remember(configuration, "token_min_tokens", std::to_string(options.token_min_tokens), "default");
    remember(configuration, "token_max_frequency", std::to_string(options.token_max_frequency), "default");
    remember(configuration, "token_max_candidates", std::to_string(options.token_max_candidates), "default");
    remember(configuration, "compdb", options.compilation_database.string(), "default");
    remember(configuration, "color", feature_text(options.color), "default");
    remember(configuration, "animation", feature_text(options.animation), "default");
    remember(configuration, "hyperlinks", feature_text(options.hyperlinks), "default");
    remember(configuration, "unicode", feature_text(options.unicode), "default");
    remember(configuration, "ui", ui_text(options.ui_mode), "default");
    remember(configuration, "width", options.width ? std::to_string(*options.width) : "auto", "default");
    remember(configuration, "include_system", bool_text(options.include_system_dependencies), "default");
    remember(configuration, "max_deps", std::to_string(options.max_dependencies), "default");
    remember(configuration, "call_depth", std::to_string(options.call_depth), "default");
    remember(configuration, "limit", std::to_string(options.result_limit), "default");
    remember(configuration, "retain_transactions",
             options.retain_transactions ? std::to_string(*options.retain_transactions) : "unset", "default");
}

void mark_cli_origins(const CliOptions &options, EffectiveConfiguration &configuration) {
    for (const auto &key : options.explicit_options) {
        std::string value;
        if (key == "backend") value = backend_text(options.backend);
        else if (key == "cache") value = bool_text(options.cache);
        else if (key == "record") value = bool_text(options.record);
        else if (key == "verify_incremental") value = bool_text(options.verify_incremental);
        else if (key == "oracle_fail_closed") value = bool_text(options.oracle_fail_closed);
        else if (key == "token_index") value = bool_text(options.token_index);
        else if (key == "window_lines") value = std::to_string(options.window_lines);
        else if (key == "min_nonblank_lines") value = std::to_string(options.minimum_nonblank_lines);
        else if (key == "max_findings") value = std::to_string(options.max_findings);
        else if (key == "token_gram") value = std::to_string(options.token_gram);
        else if (key == "token_winnow") value = std::to_string(options.token_winnow);
        else if (key == "token_min_lines") value = std::to_string(options.token_min_lines);
        else if (key == "token_min_tokens") value = std::to_string(options.token_min_tokens);
        else if (key == "token_max_frequency") value = std::to_string(options.token_max_frequency);
        else if (key == "token_max_candidates") value = std::to_string(options.token_max_candidates);
        else if (key == "compdb") value = options.compilation_database.string();
        else if (key == "color") value = feature_text(options.color);
        else if (key == "animation") value = feature_text(options.animation);
        else if (key == "hyperlinks") value = feature_text(options.hyperlinks);
        else if (key == "unicode") value = feature_text(options.unicode);
        else if (key == "ui") value = ui_text(options.ui_mode);
        else if (key == "width") value = options.width ? std::to_string(*options.width) : "auto";
        else if (key == "include_system") value = bool_text(options.include_system_dependencies);
        else if (key == "max_deps") value = std::to_string(options.max_dependencies);
        else if (key == "call_depth") value = std::to_string(options.call_depth);
        else if (key == "limit") value = std::to_string(options.result_limit);
        else if (key == "retain_transactions") value = options.retain_transactions
            ? std::to_string(*options.retain_transactions) : "unset";
        else if (key == "exclude") value = "[" + std::to_string(options.excluded_directories.size()) + " entries]";
        else continue;
        remember(configuration, key, value, "cli");
    }
}

} // namespace

const std::vector<ConfigurationEnvironmentSpec> &configuration_environment_specs() {
    static const std::vector<ConfigurationEnvironmentSpec> specs{
        {"DRYC_CONFIG", "config_path", "Override the project-settings file path"},
        {"DRYC_BACKEND", "backend", "Default analysis backend: auto | clang | lexical"},
        {"DRYC_CACHE", "cache", "Default disposable-cache policy: true | false"},
        {"DRYC_RECORD", "record", "Default run/finding/project-graph recording: true | false"},
        {"DRYC_VERIFY_INCREMENTAL", "verify_incremental", "Run a clean recomputation oracle after scans: true | false"},
        {"DRYC_ORACLE_FAIL_CLOSED", "oracle_fail_closed", "Fail scans when incremental oracle diverges: true | false"},
        {"DRYC_TOKEN_INDEX", "token_index", "Default advisory token-index policy: true | false"},
        {"DRYC_WINDOW_LINES", "window_lines", "Default exact-window line span"},
        {"DRYC_MIN_NONBLANK_LINES", "min_nonblank_lines", "Default minimum nonblank lines per exact window"},
        {"DRYC_MAX_FINDINGS", "max_findings", "Default human finding presentation budget"},
        {"DRYC_TOKEN_GRAM", "token_gram", "Default normalized token k-gram width"},
        {"DRYC_TOKEN_WINNOW", "token_winnow", "Default winnowing window"},
        {"DRYC_TOKEN_MIN_LINES", "token_min_lines", "Default minimum near-miss source span"},
        {"DRYC_TOKEN_MIN_TOKENS", "token_min_tokens", "Default minimum normalized-token match"},
        {"DRYC_TOKEN_MAX_FREQUENCY", "token_max_frequency", "Default high-frequency anchor suppression threshold"},
        {"DRYC_TOKEN_MAX_CANDIDATES", "token_max_candidates", "Default advisory candidate budget"},
        {"DRYC_COMPDB", "compdb", "Default compilation-database override"},
        {"DRYC_EXCLUDE", "exclude", "Comma-separated directory names to exclude"},
        {"DRYC_COLOR", "color", "Default color mode: auto | always | never"},
        {"DRYC_ANIMATION", "animation", "Default animation mode: auto | always | never"},
        {"DRYC_HYPERLINKS", "hyperlinks", "Default OSC-8 hyperlink mode: auto | always | never"},
        {"DRYC_UNICODE", "unicode", "Default Unicode-glyph mode: auto | always | never"},
        {"DRYC_UI", "ui", "Default explorer viewport: inline | alternate"},
        {"DRYC_WIDTH", "width", "Default terminal-width override"},
        {"DRYC_INCLUDE_SYSTEM", "include_system", "Default dependency-view system-header policy: true | false"},
        {"DRYC_MAX_DEPS", "max_deps", "Default dependency rows rendered per translation unit"},
        {"DRYC_CALL_DEPTH", "call_depth", "Default reverse-call expansion depth"},
        {"DRYC_LIMIT", "limit", "Default graph/change/explorer row budget"},
        {"DRYC_RETAIN_TRANSACTIONS", "retain_transactions", "Default preview/apply history-retention count for compact"},
    };
    return specs;
}

EffectiveConfiguration apply_configuration(CliOptions &options) {
    EffectiveConfiguration configuration;
    configuration.project_root = project_root(options.path);
    seed_defaults(options, configuration);

    if (options.use_project_config) {
        if (!options.config_file.empty()) configuration.settings_path = options.config_file;
        else if (const char *env = env_value("DRYC_CONFIG")) configuration.settings_path = env;
        else configuration.settings_path = configuration.project_root / ".dryc" / "settings";

        std::vector<std::string> excludes;
        const auto values = read_settings(configuration.settings_path, excludes);
        configuration.settings_loaded = std::filesystem::is_regular_file(configuration.settings_path);
        for (const auto &[key, value] : values) apply_key(options, configuration, key, value, "project");
        for (const auto &exclude : excludes) apply_exclude(options, configuration, exclude, "project");
    }

    for (const auto &entry : configuration_environment_specs()) {
        if (entry.key == "config_path" || entry.key == "exclude") continue;
        if (const char *value = env_value(entry.name.c_str())) {
            apply_key(options, configuration, entry.key, value, std::string("env:") + entry.name);
        }
    }
    if (const char *value = env_value("DRYC_EXCLUDE")) {
        std::stringstream items(value);
        std::string item;
        while (std::getline(items, item, ',')) apply_exclude(options, configuration, item, "env:DRYC_EXCLUDE");
    }

    mark_cli_origins(options, configuration);
    if (options.minimum_nonblank_lines > options.window_lines) {
        throw CliUsageError("effective min_nonblank_lines cannot exceed window_lines");
    }
    return configuration;
}

std::string effective_configuration_json(const CliOptions &options,
                                         const EffectiveConfiguration &configuration) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"" << configuration.schema << "\",\n"
        << "  \"project_root\":\"" << escape_json(configuration.project_root.string()) << "\",\n"
        << "  \"settings_path\":\"" << escape_json(configuration.settings_path.string()) << "\",\n"
        << "  \"settings_loaded\":" << (configuration.settings_loaded ? "true" : "false") << ",\n"
        << "  \"precedence\":\"cli > environment > project > defaults\",\n"
        << "  \"effective\":{\n"
        << "    \"backend\":\"" << backend_text(options.backend) << "\",\n"
        << "    \"cache\":" << bool_text(options.cache) << ",\n"
        << "    \"record\":" << bool_text(options.record) << ",\n"
        << "    \"verify_incremental\":" << bool_text(options.verify_incremental) << ",\n"
        << "    \"oracle_fail_closed\":" << bool_text(options.oracle_fail_closed) << ",\n"
        << "    \"token_index\":" << bool_text(options.token_index) << ",\n"
        << "    \"window_lines\":" << options.window_lines << ",\n"
        << "    \"min_nonblank_lines\":" << options.minimum_nonblank_lines << ",\n"
        << "    \"max_findings\":" << options.max_findings << ",\n"
        << "    \"token_gram\":" << options.token_gram << ",\n"
        << "    \"token_winnow\":" << options.token_winnow << ",\n"
        << "    \"token_min_lines\":" << options.token_min_lines << ",\n"
        << "    \"token_min_tokens\":" << options.token_min_tokens << ",\n"
        << "    \"token_max_frequency\":" << options.token_max_frequency << ",\n"
        << "    \"token_max_candidates\":" << options.token_max_candidates << ",\n"
        << "    \"compdb\":\"" << escape_json(options.compilation_database.string()) << "\",\n"
        << "    \"color\":\"" << feature_text(options.color) << "\",\n"
        << "    \"animation\":\"" << feature_text(options.animation) << "\",\n"
        << "    \"hyperlinks\":\"" << feature_text(options.hyperlinks) << "\",\n"
        << "    \"unicode\":\"" << feature_text(options.unicode) << "\",\n"
        << "    \"ui\":\"" << ui_text(options.ui_mode) << "\",\n"
        << "    \"width\":\"" << (options.width ? std::to_string(*options.width) : "auto") << "\",\n"
        << "    \"include_system\":" << bool_text(options.include_system_dependencies) << ",\n"
        << "    \"max_deps\":" << options.max_dependencies << ",\n"
        << "    \"call_depth\":" << options.call_depth << ",\n"
        << "    \"limit\":" << options.result_limit << ",\n"
        << "    \"retain_transactions\":";
    if (options.retain_transactions) out << *options.retain_transactions; else out << "null";
    out << "\n  },\n"
        << "  \"origins\":[";
    for (std::size_t i = 0; i < configuration.origins.size(); ++i) {
        if (i) out << ',';
        const auto &origin = configuration.origins[i];
        out << "{\"key\":\"" << escape_json(origin.key) << "\",\"value\":\""
            << escape_json(origin.value) << "\",\"source\":\"" << escape_json(origin.source) << "\"}";
    }
    out << "]\n}";
    return out.str();
}

void write_default_settings(const std::filesystem::path &root,
                            const std::filesystem::path &explicit_path,
                            bool force) {
    const auto base = project_root(root);
    const auto path = explicit_path.empty() ? base / ".dryc" / "settings" : explicit_path;
    if (std::filesystem::exists(path) && !force) {
        throw std::runtime_error("settings already exist at " + path.string() + "; use --force to replace");
    }
    std::filesystem::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::trunc);
    if (!out) throw std::runtime_error("cannot write " + path.string());
    out << "# dryc project settings\n"
           "# precedence: CLI > environment > this file > built-in defaults\n"
           "# verification commands remain in .dryc/config; this file controls analysis/presentation.\n\n"
           "backend = auto\n"
           "cache = true\n"
           "record = true\n"
           "verify_incremental = false\n"
           "oracle_fail_closed = true\n"
           "token_index = true\n"
           "window_lines = 8\n"
           "min_nonblank_lines = 5\n"
           "max_findings = 50\n"
           "token_gram = 28\n"
           "token_winnow = 8\n"
           "token_min_lines = 4\n"
           "token_min_tokens = 32\n"
           "token_max_frequency = 48\n"
           "token_max_candidates = 2048\n"
           "color = auto\n"
           "animation = auto\n"
           "hyperlinks = auto\n"
           "unicode = auto\n"
           "ui = inline\n"
           "include_system = false\n"
           "max_deps = 30\n"
           "call_depth = 1\n"
           "limit = 50\n"
           "# retain_transactions = 10\n"
           "# compdb = build/compile_commands.json\n"
           "# exclude = vendor\n";
}

} // namespace dryc
