#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace dryc {

struct TransactionAuditIssue {
    std::string severity;
    std::string code;
    std::filesystem::path path;
    std::string detail;
};

struct TransactionAuditReport {
    std::string schema{"dryc.transaction-audit.v2"};
    std::filesystem::path root;
    bool current_pointer_present{};
    bool current_pointer_valid{};
    bool current_manifest_valid{};
    bool gc_safe{};
    std::string current_transaction_id;
    std::size_t manifests_total{};
    std::size_t manifests_valid{};
    std::size_t manifests_invalid{};
    std::size_t referenced_generations{};
    std::size_t generations_present{};
    std::size_t generations_valid{};
    std::size_t generations_missing{};
    std::size_t generations_corrupt{};
    std::size_t unreachable_generations{};
    std::size_t unreachable_bytes{};
    std::vector<std::filesystem::path> unreachable_paths;
    std::vector<TransactionAuditIssue> issues;

    [[nodiscard]] bool healthy() const;
};


struct TransactionCompactionReport {
    std::string schema{"dryc.transaction-compaction.v2"};
    std::filesystem::path root;
    std::size_t retain{};
    bool requested_apply{};
    bool applied{};
    bool refused{};
    std::size_t manifests_pruned{};
    std::size_t generation_files_removed{};
    std::size_t generation_bytes_removed{};
    std::vector<std::filesystem::path> pruned_manifests;
    TransactionAuditReport before;
    TransactionAuditReport after;
};

struct TransactionGcReport {
    std::string schema{"dryc.transaction-gc.v2"};
    std::filesystem::path root;
    bool requested_apply{};
    bool applied{};
    bool refused{};
    std::size_t files_removed{};
    std::size_t bytes_removed{};
    std::vector<std::filesystem::path> removed_paths;
    TransactionAuditReport before;
    TransactionAuditReport after;
};

[[nodiscard]] TransactionAuditReport audit_intelligence_store(
    const std::filesystem::path &root);
[[nodiscard]] TransactionCompactionReport compact_intelligence_store(
    const std::filesystem::path &root,
    std::size_t retain,
    bool apply);
[[nodiscard]] TransactionGcReport garbage_collect_intelligence_store(
    const std::filesystem::path &root,
    bool apply);
[[nodiscard]] std::string transaction_audit_json(const TransactionAuditReport &report);
[[nodiscard]] std::string transaction_gc_json(const TransactionGcReport &report);
[[nodiscard]] std::string transaction_compaction_json(const TransactionCompactionReport &report);

} // namespace dryc
