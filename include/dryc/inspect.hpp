#pragma once

#include "dryc/model.hpp"

#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace dryc {

struct SourceLine {
    std::size_t number{};
    std::string text;
    bool inside_finding{};
};

struct SourceFragment {
    CloneLocation location;
    std::filesystem::path resolved_path;
    std::vector<SourceLine> lines;
};

struct FindingInspection {
    CloneCluster finding;
    std::vector<SourceFragment> fragments;
};

[[nodiscard]] FindingInspection inspect_finding(const std::filesystem::path &root,
                                                const CloneCluster &finding,
                                                std::size_t context_lines = 2);
[[nodiscard]] std::string inspection_json(const FindingInspection &inspection);

} // namespace dryc
