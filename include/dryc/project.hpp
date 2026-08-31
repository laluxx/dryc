#pragma once

#include <cstddef>
#include <filesystem>

namespace dryc {

struct ProjectInfo {
    std::filesystem::path root;
    std::filesystem::path compilation_database;
    std::size_t compilation_commands{};
};

[[nodiscard]] ProjectInfo inspect_project(const std::filesystem::path &root);

} // namespace dryc
