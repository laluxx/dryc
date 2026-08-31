#pragma once

#include "dryc/model.hpp"
#include "dryc/token_index.hpp"

#include <filesystem>
#include <functional>
#include <string_view>
#include <vector>

namespace dryc {

class IncrementalOracleError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

enum class ScanPhase {
    discover,
    read,
    parse,
    fingerprint,
    cluster,
    rank,
};

enum class BackendPreference {
    automatic,
    lexical,
    clang,
};

using ProgressCallback = std::function<void(ScanPhase phase,
                                            std::size_t current,
                                            std::size_t total,
                                            std::string_view detail)>;

struct ScanOptions {
    std::size_t window_lines{8};
    std::size_t minimum_nonblank_lines{5};
    std::size_t max_clusters{50};
    BackendPreference backend{BackendPreference::automatic};
    bool persistent_cache{true};
    bool token_index_enabled{true};
    bool verify_incremental{};
    bool oracle_fail_closed{true};
    bool canonical_reference_fusion{};
    std::filesystem::path compilation_database;
    std::vector<std::string> excluded_directories;
    std::vector<std::string> configuration_sources;
    TokenIndexOptions token_index{};
};

[[nodiscard]] ScanReport scan_tree(const std::filesystem::path &root,
                                   const ScanOptions &options = {},
                                   ProgressCallback progress = {});

[[nodiscard]] const char *phase_name(ScanPhase phase);

} // namespace dryc
