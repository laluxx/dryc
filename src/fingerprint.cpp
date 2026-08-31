#include "dryc/fingerprint.hpp"

#include <cstdint>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace dryc {
namespace {

constexpr std::uint64_t fnv_offset = 1469598103934665603ULL;
constexpr std::uint64_t fnv_prime = 1099511628211ULL;

void feed(std::uint64_t &hash, std::string_view value) {
    for (const char raw : value) {
        const auto ch = static_cast<unsigned char>(raw);
        hash ^= static_cast<std::uint64_t>(ch);
        hash *= fnv_prime;
    }
}

std::string finish(std::uint64_t hash) {
    std::ostringstream out;
    out << std::hex << std::setw(16) << std::setfill('0') << hash;
    return out.str();
}

} // namespace

std::string stable_fingerprint(std::string_view value) {
    std::uint64_t hash = fnv_offset;
    feed(hash, value);
    return finish(hash);
}

std::string stable_fingerprint(const std::vector<std::string> &parts) {
    std::uint64_t hash = fnv_offset;
    for (const auto &part : parts) {
        feed(hash, part);
        const char separator = '\x1f';
        feed(hash, std::string_view(&separator, 1));
    }
    return finish(hash);
}

std::string file_fingerprint(const std::filesystem::path &path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("cannot hash " + path.string());

    std::uint64_t hash = fnv_offset;
    char buffer[8192];
    while (input) {
        input.read(buffer, static_cast<std::streamsize>(sizeof(buffer)));
        const auto count = input.gcount();
        if (count > 0) {
            feed(hash, std::string_view(buffer, static_cast<std::size_t>(count)));
        }
    }
    return finish(hash);
}

} // namespace dryc
