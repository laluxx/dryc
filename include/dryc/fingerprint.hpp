#pragma once

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace dryc {

// Stable, deterministic content identity used for correspondence and manifests.
// This is intentionally not a cryptographic security primitive.
[[nodiscard]] std::string stable_fingerprint(std::string_view value);
[[nodiscard]] std::string stable_fingerprint(const std::vector<std::string> &parts);
[[nodiscard]] std::string file_fingerprint(const std::filesystem::path &path);

} // namespace dryc
