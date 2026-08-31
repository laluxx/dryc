#pragma once

#include "dryc/model.hpp"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace dryc {

struct TokenIndexOptions {
    std::size_t gram_tokens{28};
    std::size_t winnow_window{8};
    std::size_t minimum_span_lines{4};
    std::size_t minimum_match_tokens{32};
    std::size_t max_anchor_frequency{48};
    std::size_t max_candidates{2048};
};

struct TokenRetrievalReplay {
    std::string generation;
    std::string transaction_fingerprint;
    std::size_t tokens{};
    std::size_t grams{};
    std::size_t anchors{};
    std::vector<CloneCluster> candidates;
};

struct TokenIndexStats {
    std::size_t tokens{};
    std::size_t grams{};
    std::size_t anchors{};
    std::size_t repeated_anchors{};
    std::size_t suppressed_high_frequency_groups{};
    std::size_t cache_hits{};
    std::size_t cache_misses{};
    std::size_t cache_writes{};

    // Cycle 14: differential retrieval is a transaction over per-file anchor
    // shards and the previous uncapped candidate generation. These counters are
    // evidence about reuse; they never change clone truth or ranking policy.
    std::size_t anchor_cache_hits{};
    std::size_t anchor_cache_misses{};
    std::size_t anchor_cache_writes{};
    std::size_t retrieval_files_reused{};
    std::size_t retrieval_files_rebuilt{};
    std::size_t retrieval_files_removed{};
    std::size_t retrieval_pairs_planned{};
    std::size_t retrieval_pairs_reconsidered{};
    std::size_t retrieval_candidates_reused{};
    std::size_t retrieval_candidates_rebuilt{};
    std::size_t retrieval_candidates_total{};
    bool retrieval_snapshot_loaded{};
    bool retrieval_snapshot_written{};
    std::string retrieval_transaction_fingerprint;
    std::string retrieval_generation;
};

[[nodiscard]] std::vector<CloneCluster> indexed_token_clusters(
    const std::vector<SourceFile> &files,
    const TokenIndexOptions &options = {},
    TokenIndexStats *stats = nullptr,
    const std::filesystem::path &cache_directory = {});

[[nodiscard]] std::optional<TokenRetrievalReplay> load_current_token_retrieval(
    const std::filesystem::path &root);
[[nodiscard]] bool validate_token_retrieval_generation(const std::filesystem::path &path);

} // namespace dryc
