#pragma once

#include "dryc/analyzer.hpp"
#include "dryc/explorer.hpp"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <stdexcept>
#include <vector>

namespace dryc {

enum class FeatureMode { automatic, always, never };
enum class OutputMode { terminal, json, sarif };

class CliUsageError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct CliOptions {
    std::string command{"scan"};
    std::string mission_action;
    std::string config_action;
    std::string completion_shell;
    std::filesystem::path path{"."};
    std::optional<std::size_t> target_id;
    std::filesystem::path impact_file;
    std::string query_expression;

    OutputMode output{OutputMode::terminal};
    BackendPreference backend{BackendPreference::automatic};
    bool strict{};
    bool record{true};
    bool cache{true};
    bool token_index{true};
    bool accept{};
    bool quiet{};
    bool help_all{};
    bool force{};
    bool use_project_config{true};
    bool memory_only{};
    bool verify_incremental{};
    bool oracle_fail_closed{true};

    FeatureMode color{FeatureMode::automatic};
    FeatureMode animation{FeatureMode::automatic};
    FeatureMode hyperlinks{FeatureMode::automatic};
    FeatureMode unicode{FeatureMode::automatic};
    ExplorerUiMode ui_mode{ExplorerUiMode::inline_mode};
    std::optional<std::size_t> width;
    std::optional<std::size_t> retain_transactions;

    std::size_t window_lines{8};
    std::size_t minimum_nonblank_lines{5};
    std::size_t max_findings{50};
    std::size_t token_gram{28};
    std::size_t token_winnow{8};
    std::size_t token_min_lines{4};
    std::size_t token_min_tokens{32};
    std::size_t token_max_frequency{48};
    std::size_t token_max_candidates{2048};
    std::filesystem::path compilation_database;
    std::filesystem::path config_file;
    std::vector<std::string> excluded_directories;
    std::vector<std::string> explicit_options;
    bool include_system_dependencies{};
    std::size_t max_dependencies{30};
    std::size_t call_depth{1};
    std::size_t result_limit{50};
};

struct CliParseResult {
    CliOptions options;
    bool exit_early{};
    int exit_code{};
};

[[nodiscard]] CliParseResult parse_cli(int argc, char **argv);
void print_help(const std::optional<std::string> &command = std::nullopt,
                bool exhaustive = false);
void print_version();
[[nodiscard]] std::string cli_manifest_json(const std::optional<std::string> &command = std::nullopt);
[[nodiscard]] std::string completion_script(std::string_view shell);
[[nodiscard]] bool cli_option_was_explicit(const CliOptions &options, std::string_view canonical);

[[nodiscard]] const char *output_mode_name(OutputMode mode);
[[nodiscard]] const char *feature_mode_name(FeatureMode mode);

} // namespace dryc
