#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace dryc {


class IntelligenceWriteLock {
public:
    explicit IntelligenceWriteLock(const std::filesystem::path &root);
    ~IntelligenceWriteLock();
    IntelligenceWriteLock(const IntelligenceWriteLock &) = delete;
    IntelligenceWriteLock &operator=(const IntelligenceWriteLock &) = delete;
private:
    std::intptr_t native_handle_{-1};
    std::filesystem::path path_;
};

[[nodiscard]] const char *transaction_durability_status();

struct IntelligenceManifest {
    std::string schema{"dryc.project-intelligence-transaction.v2"};
    std::string transaction_id;
    std::string parent_transaction_id;
    std::string source_tree_fingerprint;
    std::string analysis_fingerprint;
    std::string retrieval_generation;
    std::string canonical_generation;
    std::string graph_generation;
    std::string evidence_generation;
};

[[nodiscard]] std::filesystem::path intelligence_directory(const std::filesystem::path &root);
[[nodiscard]] std::filesystem::path retrieval_generation_directory(const std::filesystem::path &root);
[[nodiscard]] std::filesystem::path canonical_generation_directory(const std::filesystem::path &root);
[[nodiscard]] std::filesystem::path graph_generation_directory(const std::filesystem::path &root);
[[nodiscard]] std::filesystem::path transaction_evidence_directory(const std::filesystem::path &root);
[[nodiscard]] std::optional<IntelligenceManifest> load_current_intelligence_manifest(
    const std::filesystem::path &root);
[[nodiscard]] std::optional<IntelligenceManifest> load_intelligence_manifest_file(
    const std::filesystem::path &path);
[[nodiscard]] std::filesystem::path current_retrieval_generation_path(const std::filesystem::path &root);
[[nodiscard]] std::filesystem::path current_canonical_generation_path(const std::filesystem::path &root);
[[nodiscard]] std::filesystem::path current_transaction_graph_path(const std::filesystem::path &root);
void commit_intelligence_manifest(const std::filesystem::path &root,
                                  const IntelligenceManifest &manifest);
void transaction_fault_point(std::string_view point);

} // namespace dryc
