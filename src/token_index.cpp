#include "dryc/token_index.hpp"
#include "dryc/fingerprint.hpp"
#include "dryc/state.hpp"
#include "dryc/transaction.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <array>
#include <system_error>
#include <cstdint>
#include <compare>
#include <limits>
#include <optional>
#include <tuple>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace dryc {
namespace {

struct Token {
    std::uint64_t normalized_hash{};
    std::uint32_t line{};
};

struct Gram {
    std::uint64_t fingerprint{};
    std::uint32_t token_begin{};
};

struct Anchor {
    std::uint32_t file_index{};
    std::uint32_t token_begin{};
};
static_assert(sizeof(Token) <= 16, "token representation regressed");
static_assert(sizeof(Gram) == 16, "gram representation must remain 16 bytes");
static_assert(sizeof(Anchor) == 8, "global anchor representation must remain 8 bytes");

bool is_identifier_start(char ch) {
    const auto value = static_cast<unsigned char>(ch);
    return std::isalpha(value) != 0 || ch == '_';
}

bool is_identifier_continue(char ch) {
    const auto value = static_cast<unsigned char>(ch);
    return std::isalnum(value) != 0 || ch == '_';
}

bool is_keyword(std::string_view word) {
    static constexpr std::string_view keywords[] = {
        "_Alignas", "_Alignof", "_Atomic", "_Bool", "_Complex", "_Generic",
        "_Imaginary", "_Noreturn", "_Static_assert", "_Thread_local", "alignas",
        "alignof", "auto", "bool", "break", "case", "char", "const", "constexpr",
        "continue", "default", "do", "double", "else", "enum", "extern", "false",
        "float", "for", "goto", "if", "inline", "int", "long", "nullptr", "register",
        "restrict", "return", "short", "signed", "sizeof", "static", "static_assert",
        "struct", "switch", "thread_local", "true", "typedef", "typeof", "typeof_unqual",
        "union", "unsigned", "void", "volatile", "while"
    };
    return std::find(std::begin(keywords), std::end(keywords), word) != std::end(keywords);
}

std::uint64_t token_hash(std::string_view text) {
    std::uint64_t hash = 1469598103934665603ULL;
    for (const char ch : text) {
        hash ^= static_cast<std::uint64_t>(static_cast<unsigned char>(ch));
        hash *= 1099511628211ULL;
    }
    return hash;
}

std::vector<Token> tokenize_source(const std::filesystem::path &path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("cannot read " + path.string());
    const std::string source((std::istreambuf_iterator<char>(input)),
                             std::istreambuf_iterator<char>());

    std::vector<Token> tokens;
    std::size_t line = 1;
    std::size_t i = 0;
    auto emit = [&](std::string_view text, std::size_t token_line) {
        if (token_line > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max()))
            throw std::runtime_error("source has too many lines for compact token coordinates: " + path.string());
        tokens.push_back(Token{token_hash(text), static_cast<std::uint32_t>(token_line)});
    };

    while (i < source.size()) {
        const char ch = source[i];
        if (ch == '\n') {
            ++line;
            ++i;
            continue;
        }
        if (std::isspace(static_cast<unsigned char>(ch)) != 0) {
            ++i;
            continue;
        }
        if (ch == '/' && i + 1 < source.size() && source[i + 1] == '/') {
            i += 2;
            while (i < source.size() && source[i] != '\n') ++i;
            continue;
        }
        if (ch == '/' && i + 1 < source.size() && source[i + 1] == '*') {
            i += 2;
            while (i + 1 < source.size()) {
                if (source[i] == '\n') ++line;
                if (source[i] == '*' && source[i + 1] == '/') {
                    i += 2;
                    break;
                }
                ++i;
            }
            continue;
        }

        const std::size_t token_line = line;
        if (ch == '"' || ch == '\'') {
            const char quote = ch;
            ++i;
            while (i < source.size()) {
                if (source[i] == '\n') ++line;
                if (source[i] == '\\' && i + 1 < source.size()) {
                    i += 2;
                    continue;
                }
                if (source[i] == quote) {
                    ++i;
                    break;
                }
                ++i;
            }
            emit(quote == '"' ? "$str" : "$char", token_line);
            continue;
        }
        if (is_identifier_start(ch)) {
            const std::size_t begin = i++;
            while (i < source.size() && is_identifier_continue(source[i])) ++i;
            const std::string_view word(source.data() + begin, i - begin);
            emit(is_keyword(word) ? std::string(word) : "$id", token_line);
            continue;
        }
        if (std::isdigit(static_cast<unsigned char>(ch)) != 0) {
            ++i;
            while (i < source.size()) {
                const char current = source[i];
                if (std::isalnum(static_cast<unsigned char>(current)) == 0 &&
                    current != '.' && current != '_' && current != '+' && current != '-') {
                    break;
                }
                ++i;
            }
            emit("$num", token_line);
            continue;
        }

        static constexpr std::string_view operators[] = {
            ">>=", "<<=", "...", "->", "++", "--", "&&", "||", "<=", ">=", "==", "!=",
            "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "##"
        };
        bool matched = false;
        for (const auto op : operators) {
            if (source.compare(i, op.size(), op) == 0) {
                emit(std::string(op), token_line);
                i += op.size();
                matched = true;
                break;
            }
        }
        if (matched) continue;

        emit(std::string(1, ch), token_line);
        ++i;
    }
    return tokens;
}

constexpr std::array<char, 8> token_cache_magic{'D','R','Y','C','T','K','0','2'};

std::uint64_t token_cache_checksum(const std::vector<Token> &tokens) {
    std::uint64_t hash = 1469598103934665603ULL;
    const auto mix = [&](std::uint64_t value, std::uint64_t &state) {
        for (unsigned shift = 0; shift < 64; shift += 8) {
            state ^= (value >> shift) & 0xffULL;
            state *= 1099511628211ULL;
        }
    };
    for (const auto &token : tokens) {
        mix(token.normalized_hash, hash);
        mix(static_cast<std::uint64_t>(token.line), hash);
    }
    return hash;
}

bool load_token_cache(const std::filesystem::path &path, std::vector<Token> &tokens) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return false;

    std::array<char, 8> magic{};
    input.read(magic.data(), static_cast<std::streamsize>(magic.size()));
    if (!input || magic != token_cache_magic) return false;

    std::uint64_t count{};
    input.read(reinterpret_cast<char *>(&count), static_cast<std::streamsize>(sizeof(count)));
    if (!input || count > 100000000ULL) return false;

    std::vector<Token> loaded;
    loaded.reserve(static_cast<std::size_t>(count));
    for (std::uint64_t i = 0; i < count; ++i) {
        std::uint64_t hash{};
        std::uint64_t line{};
        input.read(reinterpret_cast<char *>(&hash), static_cast<std::streamsize>(sizeof(hash)));
        input.read(reinterpret_cast<char *>(&line), static_cast<std::streamsize>(sizeof(line)));
        if (!input || line == 0 || line > static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max())) {
            return false;
        }
        loaded.push_back(Token{hash, static_cast<std::uint32_t>(line)});
    }
    std::uint64_t expected_checksum{};
    input.read(reinterpret_cast<char *>(&expected_checksum),
               static_cast<std::streamsize>(sizeof(expected_checksum)));
    if (!input || token_cache_checksum(loaded) != expected_checksum) return false;
    char trailing{};
    if (input.read(&trailing, 1)) return false;
    tokens = std::move(loaded);
    return true;
}

bool save_token_cache(const std::filesystem::path &path, const std::vector<Token> &tokens) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) return false;

    auto temporary = path; temporary += ".tmp";
    {
        std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
        if (!output) return false;
        output.write(token_cache_magic.data(), static_cast<std::streamsize>(token_cache_magic.size()));
        const std::uint64_t count = static_cast<std::uint64_t>(tokens.size());
        output.write(reinterpret_cast<const char *>(&count), static_cast<std::streamsize>(sizeof(count)));
        for (const auto &token : tokens) {
            const std::uint64_t hash = token.normalized_hash;
            const std::uint64_t line = static_cast<std::uint64_t>(token.line);
            output.write(reinterpret_cast<const char *>(&hash), static_cast<std::streamsize>(sizeof(hash)));
            output.write(reinterpret_cast<const char *>(&line), static_cast<std::streamsize>(sizeof(line)));
        }
        const std::uint64_t checksum = token_cache_checksum(tokens);
        output.write(reinterpret_cast<const char *>(&checksum),
                     static_cast<std::streamsize>(sizeof(checksum)));
        if (!output) {
            output.close();
            std::filesystem::remove(temporary, ec);
            return false;
        }
    }

    std::filesystem::rename(temporary, path, ec);
    if (!ec) return true;
    ec.clear();
    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temporary, path, ec);
    if (ec) {
        std::filesystem::remove(temporary, ec);
        return false;
    }
    return true;
}

std::vector<Token> tokenize_cached(const SourceFile &file,
                                   const std::filesystem::path &cache_directory,
                                   TokenIndexStats &stats) {
    if (!cache_directory.empty() && !file.content_fingerprint.empty()) {
        const auto path = cache_directory / (file.content_fingerprint + ".tok");
        std::vector<Token> tokens;
        if (load_token_cache(path, tokens)) {
            ++stats.cache_hits;
            return tokens;
        }
        ++stats.cache_misses;
        tokens = tokenize_source(file.path);
        if (save_token_cache(path, tokens)) ++stats.cache_writes;
        return tokens;
    }
    return tokenize_source(file.path);
}

std::vector<Gram> make_grams(const std::vector<Token> &tokens, std::size_t gram_tokens) {
    std::vector<Gram> grams;
    if (gram_tokens == 0 || tokens.size() < gram_tokens) return grams;

    // Polynomial prefix hashing makes every overlapping k-gram O(1) after one
    // linear pass. Unsigned overflow is intentional modulo-2^64 arithmetic.
    constexpr std::uint64_t base = 11400714819323198485ULL;
    std::vector<std::uint64_t> prefix(tokens.size() + 1, 0);
    std::uint64_t power = 1;
    for (std::size_t i = 0; i < gram_tokens; ++i) power *= base;
    for (std::size_t i = 0; i < tokens.size(); ++i) {
        prefix[i + 1] = prefix[i] * base + tokens[i].normalized_hash;
    }

    grams.reserve(tokens.size() - gram_tokens + 1);
    for (std::size_t begin = 0; begin + gram_tokens <= tokens.size(); ++begin) {
        const std::uint64_t hash = prefix[begin + gram_tokens] - prefix[begin] * power;
        if (begin > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max()))
            throw std::runtime_error("token stream exceeds compact gram coordinate limit");
        grams.push_back(Gram{hash, static_cast<std::uint32_t>(begin)});
    }
    return grams;
}

std::vector<Gram> winnow(const std::vector<Gram> &grams, std::size_t window) {
    if (grams.empty()) return {};
    if (window <= 1 || grams.size() <= window) {
        if (grams.size() <= window) {
            const auto it = std::min_element(grams.begin(), grams.end(), [](const Gram &a, const Gram &b) {
                if (a.fingerprint != b.fingerprint) return a.fingerprint < b.fingerprint;
                return a.token_begin > b.token_begin;
            });
            return it == grams.end() ? std::vector<Gram>{} : std::vector<Gram>{*it};
        }
        return grams;
    }

    std::vector<Gram> selected;
    std::size_t last_position = static_cast<std::size_t>(-1);
    for (std::size_t begin = 0; begin + window <= grams.size(); ++begin) {
        std::size_t best = begin;
        for (std::size_t i = begin + 1; i < begin + window; ++i) {
            if (grams[i].fingerprint < grams[best].fingerprint ||
                (grams[i].fingerprint == grams[best].fingerprint && i > best)) {
                best = i;
            }
        }
        if (best != last_position) {
            selected.push_back(grams[best]);
            last_position = best;
        }
    }
    return selected;
}



constexpr std::array<char, 8> anchor_cache_magic{'D','R','Y','C','A','N','0','2'};
constexpr std::string_view retrieval_magic = "DRYC_TOKEN_RETRIEVAL_V1";

struct AnchorShard {
    std::size_t gram_count{};
    std::vector<Gram> anchors;
};

struct RetrievalFile {
    std::string path;
    std::string content_fingerprint;
};

struct RetrievalSnapshot {
    std::string settings_fingerprint;
    std::vector<RetrievalFile> files;
    std::vector<CloneCluster> candidates;
    std::size_t tokens{};
    std::size_t grams{};
    std::size_t anchors{};
    std::size_t repeated_anchors{};
    std::size_t suppressed_groups{};
    std::string checksum;
};

std::string normalized_path_text(const std::filesystem::path &path) {
    std::error_code ec;
    auto value = std::filesystem::weakly_canonical(path, ec);
    if (!ec) return value.string();
    value = std::filesystem::absolute(path, ec);
    return (ec ? path.lexically_normal() : value.lexically_normal()).string();
}

std::string retrieval_settings_fingerprint(const TokenIndexOptions &options) {
    return stable_fingerprint(std::vector<std::string>{
        "token-retrieval-settings-v1",
        std::to_string(options.gram_tokens),
        std::to_string(options.winnow_window),
        std::to_string(options.minimum_span_lines),
        std::to_string(options.minimum_match_tokens),
        std::to_string(options.max_anchor_frequency),
        std::to_string(options.max_candidates),
    });
}

std::string anchor_key(std::string_view content_fingerprint,
                       const TokenIndexOptions &options) {
    return stable_fingerprint(std::vector<std::string>{
        "token-anchor-shard-v2",
        std::string(content_fingerprint),
        std::to_string(options.gram_tokens),
        std::to_string(options.winnow_window),
    });
}

std::uint64_t anchor_checksum(const AnchorShard &shard) {
    std::uint64_t hash = 1469598103934665603ULL;
    const auto mix = [&](std::uint64_t value, std::uint64_t &state) {
        for (unsigned shift = 0; shift < 64; shift += 8) {
            state ^= (value >> shift) & 0xffULL;
            state *= 1099511628211ULL;
        }
    };
    mix(static_cast<std::uint64_t>(shard.gram_count), hash);
    for (const auto &gram : shard.anchors) {
        mix(gram.fingerprint, hash);
        mix(static_cast<std::uint64_t>(gram.token_begin), hash);
    }
    return hash;
}

bool load_anchor_cache(const std::filesystem::path &path, AnchorShard &shard) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return false;
    std::array<char, 8> magic{};
    input.read(magic.data(), static_cast<std::streamsize>(magic.size()));
    if (!input || magic != anchor_cache_magic) return false;
    std::uint64_t gram_count{};
    std::uint64_t count{};
    input.read(reinterpret_cast<char *>(&gram_count), static_cast<std::streamsize>(sizeof(gram_count)));
    input.read(reinterpret_cast<char *>(&count), static_cast<std::streamsize>(sizeof(count)));
    if (!input || count > 100000000ULL ||
        gram_count > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) return false;
    AnchorShard loaded;
    loaded.gram_count = static_cast<std::size_t>(gram_count);
    loaded.anchors.reserve(static_cast<std::size_t>(count));
    for (std::uint64_t i = 0; i < count; ++i) {
        std::uint64_t fingerprint{};
        std::uint32_t token_begin{};
        input.read(reinterpret_cast<char *>(&fingerprint), static_cast<std::streamsize>(sizeof(fingerprint)));
        input.read(reinterpret_cast<char *>(&token_begin), static_cast<std::streamsize>(sizeof(token_begin)));
        if (!input) return false;
        loaded.anchors.push_back(Gram{fingerprint, token_begin});
    }
    std::uint64_t expected{};
    input.read(reinterpret_cast<char *>(&expected), static_cast<std::streamsize>(sizeof(expected)));
    if (!input || anchor_checksum(loaded) != expected) return false;
    char trailing{};
    if (input.read(&trailing, 1)) return false;
    shard = std::move(loaded);
    return true;
}

bool save_anchor_cache(const std::filesystem::path &path, const AnchorShard &shard) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) return false;
    auto temporary = path; temporary += ".tmp";
    {
        std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
        if (!output) return false;
        output.write(anchor_cache_magic.data(), static_cast<std::streamsize>(anchor_cache_magic.size()));
        const auto gram_count = static_cast<std::uint64_t>(shard.gram_count);
        const auto count = static_cast<std::uint64_t>(shard.anchors.size());
        output.write(reinterpret_cast<const char *>(&gram_count), static_cast<std::streamsize>(sizeof(gram_count)));
        output.write(reinterpret_cast<const char *>(&count), static_cast<std::streamsize>(sizeof(count)));
        for (const auto &gram : shard.anchors) {
            output.write(reinterpret_cast<const char *>(&gram.fingerprint), static_cast<std::streamsize>(sizeof(gram.fingerprint)));
            output.write(reinterpret_cast<const char *>(&gram.token_begin), static_cast<std::streamsize>(sizeof(gram.token_begin)));
        }
        const auto checksum = anchor_checksum(shard);
        output.write(reinterpret_cast<const char *>(&checksum), static_cast<std::streamsize>(sizeof(checksum)));
        if (!output) return false;
    }
    std::filesystem::rename(temporary, path, ec);
    if (!ec) return true;
    ec.clear(); std::filesystem::remove(path, ec); ec.clear();
    std::filesystem::rename(temporary, path, ec);
    if (ec) { std::filesystem::remove(temporary, ec); return false; }
    return true;
}

AnchorShard anchors_cached(const SourceFile &file,
                           const std::vector<Token> &tokens,
                           const TokenIndexOptions &options,
                           const std::filesystem::path &cache_directory,
                           TokenIndexStats &stats) {
    const auto build = [&]() {
        AnchorShard shard;
        const auto grams = make_grams(tokens, options.gram_tokens);
        shard.gram_count = grams.size();
        shard.anchors = winnow(grams, options.winnow_window);
        return shard;
    };
    if (cache_directory.empty() || file.content_fingerprint.empty()) return build();
    const auto directory = cache_directory.parent_path() / "anchors-v2";
    const auto path = directory / (anchor_key(file.content_fingerprint, options) + ".anc");
    AnchorShard shard;
    if (load_anchor_cache(path, shard)) {
        ++stats.anchor_cache_hits;
        return shard;
    }
    ++stats.anchor_cache_misses;
    shard = build();
    if (save_anchor_cache(path, shard)) ++stats.anchor_cache_writes;
    return shard;
}

std::string retrieval_body(const RetrievalSnapshot &snapshot) {
    std::ostringstream out;
    out << "settings " << std::quoted(snapshot.settings_fingerprint) << '\n';
    out << "stats " << snapshot.tokens << ' ' << snapshot.grams << ' ' << snapshot.anchors << ' '
        << snapshot.repeated_anchors << ' ' << snapshot.suppressed_groups << '\n';
    for (const auto &file : snapshot.files) {
        out << "F " << std::quoted(file.path) << ' ' << std::quoted(file.content_fingerprint) << '\n';
    }
    for (const auto &cluster : snapshot.candidates) {
        out << "C " << cluster.lines << ' ' << cluster.estimated_removable_lines << ' '
            << std::setprecision(17) << cluster.confidence << ' '
            << std::quoted(cluster.preview) << ' ' << std::quoted(cluster.concept_label) << ' '
            << std::quoted(cluster.fingerprint) << ' ' << std::quoted(cluster.support_identity) << ' '
            << cluster.locations.size() << ' ' << cluster.signals.size() << '\n';
        for (const auto &location : cluster.locations) {
            out << "L " << std::quoted(normalized_path_text(location.path)) << ' '
                << location.line_begin << ' ' << location.line_end << '\n';
        }
        for (const auto &signal : cluster.signals) out << "S " << std::quoted(signal) << '\n';
    }
    return out.str();
}

std::string retrieval_checksum(const RetrievalSnapshot &snapshot) {
    return stable_fingerprint(std::vector<std::string>{"token-retrieval-generation-v1", retrieval_body(snapshot)});
}

bool load_retrieval_snapshot(const std::filesystem::path &path, RetrievalSnapshot &snapshot) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return false;
    std::string magic;
    std::getline(input, magic);
    if (magic != retrieval_magic) return false;
    std::string expected;
    if (!(input >> std::quoted(expected))) return false;
    input.get();
    const std::string body((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    RetrievalSnapshot loaded;
    std::istringstream parser(body);
    std::string record;
    CloneCluster *active = nullptr;
    std::size_t locations_left = 0;
    std::size_t signals_left = 0;
    while (parser >> record) {
        if (record == "settings") {
            parser >> std::quoted(loaded.settings_fingerprint);
        } else if (record == "stats") {
            parser >> loaded.tokens >> loaded.grams >> loaded.anchors
                   >> loaded.repeated_anchors >> loaded.suppressed_groups;
        } else if (record == "F") {
            RetrievalFile file;
            parser >> std::quoted(file.path) >> std::quoted(file.content_fingerprint);
            loaded.files.push_back(std::move(file));
        } else if (record == "C") {
            CloneCluster cluster;
            cluster.kind = CloneKind::token_indexed;
            cluster.evidence_kinds = {CloneKind::token_indexed};
            std::size_t location_count = 0;
            std::size_t signal_count = 0;
            parser >> cluster.lines >> cluster.estimated_removable_lines >> cluster.confidence
                   >> std::quoted(cluster.preview) >> std::quoted(cluster.concept_label)
                   >> std::quoted(cluster.fingerprint) >> std::quoted(cluster.support_identity)
                   >> location_count >> signal_count;
            if (location_count > 16 || signal_count > 256) return false;
            loaded.candidates.push_back(std::move(cluster));
            active = &loaded.candidates.back();
            locations_left = location_count;
            signals_left = signal_count;
        } else if (record == "L") {
            if (!active || locations_left == 0) return false;
            CloneLocation location;
            std::string path_text;
            parser >> std::quoted(path_text) >> location.line_begin >> location.line_end;
            if (location.line_begin == 0 || location.line_end < location.line_begin) return false;
            location.path = path_text;
            active->locations.push_back(std::move(location));
            --locations_left;
            if (locations_left == 0 && signals_left == 0) active = nullptr;
        } else if (record == "S") {
            if (!active || signals_left == 0) return false;
            std::string signal;
            parser >> std::quoted(signal);
            active->signals.push_back(std::move(signal));
            --signals_left;
            if (locations_left == 0 && signals_left == 0) active = nullptr;
        } else {
            return false;
        }
        if (!parser) return false;
    }
    if (active || locations_left != 0 || signals_left != 0 || loaded.settings_fingerprint.empty()) return false;
    if (stable_fingerprint(std::vector<std::string>{"token-retrieval-generation-v1", body}) != expected) return false;
    loaded.checksum = expected;
    snapshot = std::move(loaded);
    return true;
}

bool save_retrieval_snapshot(const std::filesystem::path &path, RetrievalSnapshot snapshot) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) return false;
    const std::string body = retrieval_body(snapshot);
    snapshot.checksum = stable_fingerprint(std::vector<std::string>{"token-retrieval-generation-v1", body});
    auto temporary = path; temporary += ".tmp";
    {
        std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
        if (!output) return false;
        output << retrieval_magic << '\n' << std::quoted(snapshot.checksum) << '\n' << body;
        if (!output) return false;
    }
    std::filesystem::rename(temporary, path, ec);
    if (!ec) return true;
    ec.clear();
    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temporary, path, ec);
    if (ec) {
        std::filesystem::remove(temporary, ec);
        return false;
    }
    return true;
}

using FilePair = std::pair<std::size_t, std::size_t>;

FilePair ordered_pair(std::size_t a, std::size_t b) {
    return a <= b ? FilePair{a, b} : FilePair{b, a};
}

std::optional<FilePair> cluster_file_pair(
    const CloneCluster &cluster,
    const std::unordered_map<std::string, std::size_t> &current_files) {
    if (cluster.locations.size() != 2) return std::nullopt;
    const auto left = current_files.find(normalized_path_text(cluster.locations[0].path));
    const auto right = current_files.find(normalized_path_text(cluster.locations[1].path));
    if (left == current_files.end() || right == current_files.end()) return std::nullopt;
    return ordered_pair(left->second, right->second);
}

void sort_candidates(std::vector<CloneCluster> &clusters) {
    std::sort(clusters.begin(), clusters.end(), [](const CloneCluster &a, const CloneCluster &b) {
        if (a.estimated_removable_lines != b.estimated_removable_lines) {
            return a.estimated_removable_lines > b.estimated_removable_lines;
        }
        if (a.confidence != b.confidence) return a.confidence > b.confidence;
        if (a.fingerprint != b.fingerprint) return a.fingerprint < b.fingerprint;
        if (a.locations.size() != b.locations.size()) return a.locations.size() > b.locations.size();
        const auto path_a = a.locations.empty() ? std::string{} : normalized_path_text(a.locations.front().path);
        const auto path_b = b.locations.empty() ? std::string{} : normalized_path_text(b.locations.front().path);
        if (path_a != path_b) return path_a < path_b;
        return a.concept_label < b.concept_label;
    });
}

std::vector<CloneCluster> build_candidates_for_pairs(
    const std::vector<SourceFile> &files,
    const std::vector<std::vector<Token>> &token_streams,
    const std::unordered_map<std::uint64_t, std::vector<Anchor>> &groups,
    const TokenIndexOptions &options,
    const std::set<FilePair> *only_pairs,
    TokenIndexStats &stats) {
    struct DiagonalKey {
        std::size_t file_a{};
        std::size_t file_b{};
        std::int64_t token_delta{};
        auto operator<=>(const DiagonalKey &) const = default;
    };
    struct PairHit {
        Anchor a;
        Anchor b;
    };

    std::map<DiagonalKey, std::vector<PairHit>> diagonals;
    for (const auto &[fingerprint, anchors] : groups) {
        (void)fingerprint;
        if (anchors.size() < 2) continue;
        if (anchors.size() > options.max_anchor_frequency) continue;
        for (std::size_t i = 0; i < anchors.size(); ++i) {
            for (std::size_t j = i + 1; j < anchors.size(); ++j) {
                Anchor a = anchors[i];
                Anchor b = anchors[j];
                if (std::tie(a.file_index, a.token_begin) >
                    std::tie(b.file_index, b.token_begin)) std::swap(a, b);
                const FilePair pair = ordered_pair(a.file_index, b.file_index);
                if (only_pairs && !only_pairs->contains(pair)) continue;
                if (a.file_index == b.file_index) {
                    const auto distance = b.token_begin - a.token_begin;
                    if (distance < options.gram_tokens) continue;
                }
                const auto raw_delta = b.token_begin >= a.token_begin
                    ? b.token_begin - a.token_begin : 0;
                if (raw_delta > static_cast<std::size_t>(std::numeric_limits<std::int64_t>::max())) continue;
                const std::int64_t delta = b.token_begin >= a.token_begin
                    ? static_cast<std::int64_t>(raw_delta)
                    : -static_cast<std::int64_t>(a.token_begin - b.token_begin);
                diagonals[DiagonalKey{a.file_index, b.file_index, delta}].push_back(
                    PairHit{a, b});
            }
        }
    }

    if (only_pairs) stats.retrieval_pairs_reconsidered = only_pairs->size();
    else {
        std::set<FilePair> pairs;
        for (const auto &[key, hits] : diagonals) {
            (void)hits;
            pairs.insert(ordered_pair(key.file_a, key.file_b));
        }
        stats.retrieval_pairs_reconsidered = pairs.size();
    }

    std::vector<CloneCluster> clusters;
    std::set<std::tuple<std::size_t, std::size_t, std::size_t, std::size_t,
                        std::size_t, std::size_t>> emitted_regions;
    const std::size_t max_anchor_gap = options.winnow_window * 3 + 2;
    for (auto &[key, hits] : diagonals) {
        (void)key;
        std::sort(hits.begin(), hits.end(), [](const PairHit &x, const PairHit &y) {
            return x.a.token_begin < y.a.token_begin;
        });
        if (hits.empty()) continue;

        std::size_t run_begin = 0;
        const auto emit_run = [&](std::size_t begin, std::size_t finish) {
            if (finish <= begin) return;
            const PairHit &first = hits[begin];
            const PairHit &last = hits[finish - 1];
            const auto &tokens_a = token_streams[first.a.file_index];
            const auto &tokens_b = token_streams[first.b.file_index];
            std::size_t a_begin = first.a.token_begin;
            std::size_t b_begin = first.b.token_begin;
            std::size_t a_end = static_cast<std::size_t>(last.a.token_begin) + options.gram_tokens - 1;
            std::size_t b_end = static_cast<std::size_t>(last.b.token_begin) + options.gram_tokens - 1;
            while (a_begin > 0 && b_begin > 0 &&
                   tokens_a[a_begin - 1].normalized_hash == tokens_b[b_begin - 1].normalized_hash) {
                --a_begin; --b_begin;
            }
            while (a_end + 1 < tokens_a.size() && b_end + 1 < tokens_b.size() &&
                   tokens_a[a_end + 1].normalized_hash == tokens_b[b_end + 1].normalized_hash) {
                ++a_end; ++b_end;
            }
            const std::size_t matched_tokens = a_end - a_begin + 1;
            if (matched_tokens < options.minimum_match_tokens) return;
            const auto region_key = std::tuple{first.a.file_index, first.b.file_index,
                                               a_begin, a_end, b_begin, b_end};
            if (!emitted_regions.insert(region_key).second) return;
            CloneLocation a{files[first.a.file_index].path, tokens_a[a_begin].line, tokens_a[a_end].line};
            CloneLocation b{files[first.b.file_index].path, tokens_b[b_begin].line, tokens_b[b_end].line};
            if (a.line_end < a.line_begin || b.line_end < b.line_begin) return;
            const std::size_t lines_a = a.line_end - a.line_begin + 1;
            const std::size_t lines_b = b.line_end - b.line_begin + 1;
            const std::size_t lines = std::min(lines_a, lines_b);
            if (lines < options.minimum_span_lines) return;

            std::vector<std::string> identity{
                "token-maximal-v5",
                normalized_path_text(files[first.a.file_index].path),
                normalized_path_text(files[first.b.file_index].path),
                std::to_string(a_begin),
                std::to_string(a_end),
                std::to_string(b_begin),
                std::to_string(b_end),
                std::to_string(matched_tokens),
            };
            CloneCluster cluster;
            cluster.kind = CloneKind::token_indexed;
            cluster.evidence_kinds = {CloneKind::token_indexed};
            cluster.lines = lines;
            cluster.estimated_removable_lines = lines;
            cluster.confidence = std::min(0.94, 0.86 + 0.01 * static_cast<double>(finish - begin));
            cluster.concept_label = "indexed normalized token region";
            cluster.fingerprint = stable_fingerprint(identity);

            std::vector<std::string> support{
                "token-contribution-support-v1",
                files[first.a.file_index].path.lexically_normal().string(),
                files[first.b.file_index].path.lexically_normal().string(),
                std::to_string(matched_tokens),
            };
            for (std::size_t i = a_begin; i <= a_end; ++i) {
                support.push_back("T:" + std::to_string(tokens_a[i].normalized_hash));
                if (i == std::numeric_limits<std::size_t>::max()) break;
            }
            constexpr std::size_t context_tokens = 24;
            const auto append_context = [&](const std::vector<Token> &tokens,
                                            std::size_t begin_token,
                                            std::size_t end_token,
                                            std::string_view label) {
                const std::size_t before = std::min(context_tokens, begin_token);
                for (std::size_t offset = before; offset > 0; --offset) {
                    support.push_back(std::string(label) + "B:" +
                                      std::to_string(tokens[begin_token - offset].normalized_hash));
                }
                const std::size_t after_available = tokens.size() - end_token - 1;
                const std::size_t after = std::min(context_tokens, after_available);
                for (std::size_t offset = 1; offset <= after; ++offset) {
                    support.push_back(std::string(label) + "A:" +
                                      std::to_string(tokens[end_token + offset].normalized_hash));
                }
            };
            append_context(tokens_a, a_begin, a_end, "A:");
            append_context(tokens_b, b_begin, b_end, "B:");
            cluster.support_identity = stable_fingerprint(support);
            cluster.signals = {"normalized-c-tokens", "rolling-kgram", "winnowing",
                               "inverted-index", "diagonal-extension", "maximal-extension"};
            cluster.locations = {std::move(a), std::move(b)};
            clusters.push_back(std::move(cluster));
        };

        for (std::size_t i = 1; i < hits.size(); ++i) {
            const std::size_t previous = hits[i - 1].a.token_begin;
            const std::size_t current = hits[i].a.token_begin;
            if (current > previous + max_anchor_gap) {
                emit_run(run_begin, i);
                run_begin = i;
            }
        }
        emit_run(run_begin, hits.size());
    }
    sort_candidates(clusters);
    return clusters;
}

} // namespace

std::vector<CloneCluster> indexed_token_clusters(const std::vector<SourceFile> &files,
                                                 const TokenIndexOptions &options,
                                                 TokenIndexStats *stats,
                                                 const std::filesystem::path &cache_directory) {
    TokenIndexStats local_stats;
    const std::string settings = retrieval_settings_fingerprint(options);
    const auto project_root = cache_directory.empty()
        ? std::filesystem::path{}
        : cache_directory.parent_path().parent_path().parent_path();
    const auto retrieval_path = cache_directory.empty()
        ? std::filesystem::path{}
        : current_retrieval_generation_path(project_root);
    const bool transaction_managed = !cache_directory.empty() &&
        load_current_intelligence_manifest(project_root).has_value();

    RetrievalSnapshot previous;
    bool snapshot_loaded = !retrieval_path.empty() && load_retrieval_snapshot(retrieval_path, previous) &&
                           previous.settings_fingerprint == settings;
    local_stats.retrieval_snapshot_loaded = snapshot_loaded;

    std::unordered_map<std::string, std::string> old_files;
    if (snapshot_loaded) {
        for (const auto &file : previous.files) old_files[file.path] = file.content_fingerprint;
    }
    std::unordered_map<std::string, std::size_t> current_files;
    std::set<std::string> dirty_paths;
    for (std::size_t i = 0; i < files.size(); ++i) {
        const std::string path = normalized_path_text(files[i].path);
        current_files[path] = i;
        const auto old = old_files.find(path);
        if (!snapshot_loaded || old == old_files.end() || old->second != files[i].content_fingerprint) {
            dirty_paths.insert(path);
            ++local_stats.retrieval_files_rebuilt;
        } else {
            ++local_stats.retrieval_files_reused;
        }
    }
    if (snapshot_loaded) {
        for (const auto &[path, fingerprint] : old_files) {
            (void)fingerprint;
            if (!current_files.contains(path)) {
                dirty_paths.insert(path);
                ++local_stats.retrieval_files_removed;
            }
        }
    }

    if (snapshot_loaded && dirty_paths.empty()) {
        local_stats.tokens = previous.tokens;
        local_stats.grams = previous.grams;
        local_stats.anchors = previous.anchors;
        local_stats.repeated_anchors = previous.repeated_anchors;
        local_stats.suppressed_high_frequency_groups = previous.suppressed_groups;
        local_stats.retrieval_candidates_reused = previous.candidates.size();
        local_stats.retrieval_candidates_total = previous.candidates.size();
        local_stats.retrieval_transaction_fingerprint = previous.checksum;
        if (!cache_directory.empty()) {
            local_stats.retrieval_generation = previous.checksum + ".idx";
            const auto generation_path = retrieval_generation_directory(project_root) /
                local_stats.retrieval_generation;
            RetrievalSnapshot installed;
            const bool generation_valid = load_retrieval_snapshot(generation_path, installed) &&
                installed.checksum == previous.checksum;
            if (!generation_valid) {
                if (!save_retrieval_snapshot(generation_path, previous)) {
                    throw std::runtime_error("cannot install dryc retrieval generation");
                }
                RetrievalSnapshot repaired;
                if (!load_retrieval_snapshot(generation_path, repaired) || repaired.checksum != previous.checksum) {
                    throw std::runtime_error("cannot validate dryc retrieval generation");
                }
                local_stats.retrieval_snapshot_written = true;
            }
            transaction_fault_point("after-retrieval-generation");
        }
        auto result = previous.candidates;
        sort_candidates(result);
        if (result.size() > options.max_candidates) result.resize(options.max_candidates);
        if (stats) *stats = local_stats;
        return result;
    }

    std::unordered_map<std::uint64_t, std::vector<Anchor>> groups;
    std::vector<std::vector<Token>> token_streams(files.size());
    std::vector<AnchorShard> current_anchor_shards;
    if (snapshot_loaded) current_anchor_shards.resize(files.size());
    for (std::size_t file_index = 0; file_index < files.size(); ++file_index) {
        auto tokens = tokenize_cached(files[file_index], cache_directory, local_stats);
        local_stats.tokens += tokens.size();
        auto shard = anchors_cached(files[file_index], tokens, options, cache_directory, local_stats);
        local_stats.grams += shard.gram_count;
        local_stats.anchors += shard.anchors.size();
        if (file_index > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max()))
            throw std::runtime_error("too many files for compact token anchor coordinates");
        for (const auto &gram : shard.anchors) {
            groups[gram.fingerprint].push_back(Anchor{static_cast<std::uint32_t>(file_index), gram.token_begin});
        }
        token_streams[file_index] = std::move(tokens);
        if (snapshot_loaded) current_anchor_shards[file_index] = std::move(shard);
    }

    for (const auto &[fingerprint, anchors] : groups) {
        (void)fingerprint;
        if (anchors.size() < 2) continue;
        if (anchors.size() > options.max_anchor_frequency) {
            ++local_stats.suppressed_high_frequency_groups;
            continue;
        }
        local_stats.repeated_anchors += anchors.size();
    }

    bool full_rebuild = !snapshot_loaded;
    std::unordered_set<std::uint64_t> dirty_fingerprints;
    std::unordered_map<std::uint64_t, std::size_t> old_dirty_counts;
    std::unordered_map<std::uint64_t, std::size_t> current_dirty_counts;
    if (snapshot_loaded) {
        for (const auto &path : dirty_paths) {
            const auto current = current_files.find(path);
            if (current != current_files.end()) {
                for (const auto &gram : current_anchor_shards[current->second].anchors) {
                    dirty_fingerprints.insert(gram.fingerprint);
                    ++current_dirty_counts[gram.fingerprint];
                }
            }
            const auto old = old_files.find(path);
            if (old != old_files.end() && !cache_directory.empty()) {
                const auto old_anchor_path = cache_directory.parent_path() / "anchors-v2" /
                    (anchor_key(old->second, options) + ".anc");
                AnchorShard old_shard;
                if (!load_anchor_cache(old_anchor_path, old_shard)) {
                    full_rebuild = true;
                    break;
                }
                for (const auto &gram : old_shard.anchors) {
                    dirty_fingerprints.insert(gram.fingerprint);
                    ++old_dirty_counts[gram.fingerprint];
                }
            }
        }
    }

    std::set<FilePair> impacted_pairs;
    if (!full_rebuild) {
        for (const auto &path : dirty_paths) {
            const auto it = current_files.find(path);
            if (it == current_files.end()) continue;
            for (std::size_t other = 0; other < files.size(); ++other) {
                impacted_pairs.insert(ordered_pair(it->second, other));
            }
        }
        for (const auto fingerprint : dirty_fingerprints) {
            const auto group = groups.find(fingerprint);
            const std::size_t current_total = group == groups.end() ? 0 : group->second.size();
            const std::size_t current_dirty = current_dirty_counts[fingerprint];
            const std::size_t old_dirty = old_dirty_counts[fingerprint];
            if (current_total < current_dirty) {
                full_rebuild = true;
                break;
            }
            const std::size_t old_total = current_total - current_dirty + old_dirty;
            const bool old_suppressed = old_total > options.max_anchor_frequency;
            const bool current_suppressed = current_total > options.max_anchor_frequency;
            if (old_suppressed == current_suppressed || group == groups.end()) continue;

            // Only a suppression-boundary transition can change retrieval between
            // two otherwise untouched files. Reconsider every pair represented in
            // that anchor group; ordinary shared fingerprints do not widen the
            // transaction beyond pairs touching the dirty file itself.
            std::map<std::size_t, std::size_t> counts;
            for (const auto &anchor : group->second) ++counts[anchor.file_index];
            for (auto left = counts.begin(); left != counts.end(); ++left) {
                if (left->second >= 2) impacted_pairs.insert(FilePair{left->first, left->first});
                for (auto right = std::next(left); right != counts.end(); ++right) {
                    impacted_pairs.insert(FilePair{left->first, right->first});
                }
            }
        }
        if (full_rebuild) impacted_pairs.clear();
    }

    if (full_rebuild) {
        // Upper bound before candidate construction: every unordered file pair,
        // including same-file regions, may need consideration.
        local_stats.retrieval_pairs_planned = files.size() * (files.size() + 1) / 2;
    } else {
        local_stats.retrieval_pairs_planned = impacted_pairs.size();
    }

    std::vector<CloneCluster> candidates;
    if (snapshot_loaded && !full_rebuild) {
        for (const auto &candidate : previous.candidates) {
            const auto pair = cluster_file_pair(candidate, current_files);
            if (pair && !impacted_pairs.contains(*pair)) {
                candidates.push_back(candidate);
                ++local_stats.retrieval_candidates_reused;
            }
        }
    }

    auto rebuilt = build_candidates_for_pairs(files, token_streams, groups, options,
                                               full_rebuild ? nullptr : &impacted_pairs,
                                               local_stats);
    local_stats.retrieval_candidates_rebuilt = rebuilt.size();
    candidates.insert(candidates.end(), std::make_move_iterator(rebuilt.begin()),
                      std::make_move_iterator(rebuilt.end()));
    sort_candidates(candidates);

    local_stats.retrieval_candidates_total = candidates.size();

    RetrievalSnapshot next;
    next.settings_fingerprint = settings;
    next.tokens = local_stats.tokens;
    next.grams = local_stats.grams;
    next.anchors = local_stats.anchors;
    next.repeated_anchors = local_stats.repeated_anchors;
    next.suppressed_groups = local_stats.suppressed_high_frequency_groups;
    next.candidates = candidates;
    for (const auto &file : files) {
        next.files.push_back(RetrievalFile{normalized_path_text(file.path), file.content_fingerprint});
    }
    sort_candidates(next.candidates);
    local_stats.retrieval_transaction_fingerprint = retrieval_checksum(next);
    if (!cache_directory.empty()) {
        local_stats.retrieval_generation = local_stats.retrieval_transaction_fingerprint + ".idx";
        const auto generation_path = retrieval_generation_directory(project_root) /
            local_stats.retrieval_generation;
        RetrievalSnapshot installed;
        const bool generation_valid = load_retrieval_snapshot(generation_path, installed) &&
            installed.checksum == local_stats.retrieval_transaction_fingerprint;
        if (!generation_valid) {
            if (!save_retrieval_snapshot(generation_path, next)) {
                throw std::runtime_error("cannot install dryc retrieval generation");
            }
            local_stats.retrieval_snapshot_written = true;
        }
        transaction_fault_point("after-retrieval-generation");
        if (!transaction_managed) {
            const auto legacy = state_directory(project_root) / "cache" / "retrieval-v1" / "current.idx";
            (void)save_retrieval_snapshot(legacy, next);
        }
    }

    auto result = std::move(candidates);
    if (result.size() > options.max_candidates) result.resize(options.max_candidates);
    if (stats) *stats = local_stats;
    return result;
}

std::optional<TokenRetrievalReplay> load_current_token_retrieval(
    const std::filesystem::path &root) {
    const auto path = current_retrieval_generation_path(root);
    RetrievalSnapshot snapshot;
    if (path.empty() || !load_retrieval_snapshot(path, snapshot)) return std::nullopt;
    TokenRetrievalReplay replay;
    replay.generation = path.filename().string();
    replay.transaction_fingerprint = snapshot.checksum;
    replay.tokens = snapshot.tokens;
    replay.grams = snapshot.grams;
    replay.anchors = snapshot.anchors;
    replay.candidates = std::move(snapshot.candidates);
    return replay;
}

bool validate_token_retrieval_generation(const std::filesystem::path &path) {
    RetrievalSnapshot snapshot;
    return load_retrieval_snapshot(path, snapshot);
}

} // namespace dryc
