#include "dryc/project.hpp"

#include <fstream>
#include <string>
#include <vector>

namespace dryc {
namespace {

std::size_t count_file_keys(const std::filesystem::path &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return 0;
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    std::size_t count = 0;
    std::size_t pos = 0;
    while ((pos = text.find("\"file\"", pos)) != std::string::npos) {
        ++count;
        pos += 6;
    }
    return count;
}

std::filesystem::path find_database(const std::filesystem::path &start) {
    std::filesystem::path dir = start;
    if (std::filesystem::is_regular_file(dir)) dir = dir.parent_path();

    std::error_code ec;
    dir = std::filesystem::weakly_canonical(dir, ec);
    if (ec) dir = std::filesystem::absolute(dir);

    for (;;) {
        const std::filesystem::path direct = dir / "compile_commands.json";
        if (std::filesystem::is_regular_file(direct)) return direct;

        static constexpr const char *build_dirs[] = {"build", "out", "cmake-build-debug"};
        for (const char *name : build_dirs) {
            const auto candidate = dir / name / "compile_commands.json";
            if (std::filesystem::is_regular_file(candidate)) return candidate;
        }

        const auto parent = dir.parent_path();
        if (parent.empty() || parent == dir) break;
        dir = parent;
    }
    return {};
}

} // namespace

ProjectInfo inspect_project(const std::filesystem::path &root) {
    ProjectInfo info;
    info.root = root;
    info.compilation_database = find_database(root);
    if (!info.compilation_database.empty()) {
        info.compilation_commands = count_file_keys(info.compilation_database);
    }
    return info;
}

} // namespace dryc
