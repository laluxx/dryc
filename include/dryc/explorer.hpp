#pragma once

#include "dryc/graph.hpp"

#include <cstddef>

namespace dryc {

enum class ExplorerUiMode { inline_mode, alternate_screen };

struct ExplorerOptions {
    ExplorerUiMode ui_mode{ExplorerUiMode::inline_mode};
    bool color{true};
    bool unicode{true};
    std::size_t list_limit{12};
};

[[nodiscard]] int run_explorer(const ProjectGraphStatus &status,
                               const ExplorerOptions &options = {});

} // namespace dryc
