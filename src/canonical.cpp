#include "dryc/canonical.hpp"

#include "dryc/fingerprint.hpp"
#include "dryc/state.hpp"
#include "dryc/transaction.hpp"

#include <algorithm>
#include <fstream>
#include <iomanip>
#include <limits>
#include <numeric>
#include <set>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace dryc {
namespace {

constexpr std::size_t kFusionLineBucket = 32;
constexpr std::string_view kSnapshotMagicV2 = "DRYC_CANONICAL_TRANSACTION_V2";
constexpr std::string_view kSnapshotMagicV3 = "DRYC_CANONICAL_TRANSACTION_V3";

struct SupportedFinding {
    CloneCluster cluster;
    std::vector<std::string> support;
};

std::filesystem::path normalized_path(const std::filesystem::path &path) {
    std::error_code ec;
    auto value = std::filesystem::weakly_canonical(path, ec);
    if (!ec) return value;
    value = std::filesystem::absolute(path, ec);
    return ec ? path.lexically_normal() : value.lexically_normal();
}

std::size_t overlap_lines(const CloneLocation &a, const CloneLocation &b) {
    if (normalized_path(a.path) != normalized_path(b.path)) return 0;
    const std::size_t begin = std::max(a.line_begin, b.line_begin);
    const std::size_t end = std::min(a.line_end, b.line_end);
    return end >= begin ? end - begin + 1 : 0;
}

double overlap_ratio(const CloneLocation &a, const CloneLocation &b) {
    const std::size_t overlap = overlap_lines(a, b);
    if (overlap == 0) return 0.0;
    const std::size_t a_lines = a.line_end >= a.line_begin ? a.line_end - a.line_begin + 1 : 0;
    const std::size_t b_lines = b.line_end >= b.line_begin ? b.line_end - b.line_begin + 1 : 0;
    const std::size_t denominator = std::min(a_lines, b_lines);
    return denominator == 0 ? 0.0 : static_cast<double>(overlap) / static_cast<double>(denominator);
}

bool same_finding_surface(const CloneCluster &a, const CloneCluster &b) {
    if (a.locations.size() < 2 || b.locations.size() < 2) return false;
    std::vector<bool> used(b.locations.size(), false);
    std::size_t matches = 0;
    for (const auto &left : a.locations) {
        double best = 0.0;
        std::size_t best_index = b.locations.size();
        for (std::size_t i = 0; i < b.locations.size(); ++i) {
            if (used[i]) continue;
            const double score = overlap_ratio(left, b.locations[i]);
            if (score > best) {
                best = score;
                best_index = i;
            }
        }
        if (best_index != b.locations.size() && best >= 0.65) {
            used[best_index] = true;
            ++matches;
        }
    }
    const std::size_t smaller = std::min(a.locations.size(), b.locations.size());
    return matches >= 2 && matches * 2 >= smaller;
}

int evidence_strength(CloneKind kind) {
    switch (kind) {
        case CloneKind::clang_type2: return 5;
        case CloneKind::ast_structural: return 4;
        case CloneKind::exact: return 3;
        case CloneKind::knowledge_candidate: return 2;
        case CloneKind::lexical_normalized: return 1;
        case CloneKind::token_indexed: return 1;
    }
    return 0;
}


std::vector<std::tuple<std::string, std::size_t, std::size_t>> ordered_locations(
    const CloneCluster &cluster) {
    std::vector<std::tuple<std::string, std::size_t, std::size_t>> result;
    result.reserve(cluster.locations.size());
    for (const auto &location : cluster.locations) {
        result.emplace_back(normalized_path(location.path).string(),
                            location.line_begin, location.line_end);
    }
    std::sort(result.begin(), result.end());
    return result;
}

bool cluster_order_less(const CloneCluster &a, const CloneCluster &b) {
    if (a.fingerprint != b.fingerprint) return a.fingerprint < b.fingerprint;
    if (a.concept_label != b.concept_label) return a.concept_label < b.concept_label;
    if (a.preview != b.preview) return a.preview < b.preview;
    if (a.locations.size() != b.locations.size()) return a.locations.size() < b.locations.size();
    return ordered_locations(a) < ordered_locations(b);
}

void append_unique(std::vector<std::string> &values, const std::string &value) {
    if (std::find(values.begin(), values.end(), value) == values.end()) values.push_back(value);
}

void append_unique(std::vector<CloneKind> &values, CloneKind value) {
    if (std::find(values.begin(), values.end(), value) == values.end()) values.push_back(value);
}

std::string cluster_signature(const CloneCluster &cluster) {
    std::vector<std::string> parts{
        "canonical-cluster-v6",
        std::to_string(static_cast<int>(cluster.kind)),
        std::to_string(cluster.lines),
        std::to_string(cluster.estimated_removable_lines),
        std::to_string(cluster.confidence),
        cluster.preview,
        cluster.concept_label,
        cluster.fingerprint,
    };
    for (const auto &location : cluster.locations) {
        parts.push_back("L:" + normalized_path(location.path).string() + ":" +
                        std::to_string(location.line_begin) + ":" +
                        std::to_string(location.line_end));
    }
    for (const auto kind : cluster.evidence_kinds) parts.push_back("E:" + std::to_string(static_cast<int>(kind)));
    for (const auto &value : cluster.signals) parts.push_back("S:" + value);
    for (const auto &value : cluster.risk_flags) parts.push_back("R:" + value);
    for (const auto &value : cluster.semantic_roles) parts.push_back("Q:" + value);
    return stable_fingerprint(parts);
}

std::string support_signature(const CloneCluster &cluster) {
    if (!cluster.support_identity.empty()) return cluster.support_identity;

    std::vector<std::string> parts{
        "canonical-support-v2",
        std::to_string(static_cast<int>(cluster.kind)),
        cluster.fingerprint,
        cluster.concept_label,
    };
    std::vector<std::string> paths;
    paths.reserve(cluster.locations.size());
    for (const auto &location : cluster.locations) {
        paths.push_back(normalized_path(location.path).string());
    }
    std::sort(paths.begin(), paths.end());
    for (const auto &path : paths) parts.push_back("P:" + path);
    for (const auto &role : cluster.semantic_roles) parts.push_back("Q:" + role);
    return stable_fingerprint(parts);
}

void uniquify_support_identities(std::vector<CloneCluster> &contributions) {
    std::unordered_map<std::string, std::vector<std::size_t>> groups;
    groups.reserve(contributions.size() * 2);
    for (std::size_t i = 0; i < contributions.size(); ++i) {
        groups[support_signature(contributions[i])].push_back(i);
    }

    for (auto &[base, indexes] : groups) {
        if (indexes.size() == 1) {
            contributions[indexes.front()].support_identity = base;
            continue;
        }

        // Content/context-identical token regions can legitimately occur more than
        // once in one file. Absolute lines would make these identities fragile, so
        // distinguish instances by their relative physical order *within the
        // ambiguous support-equivalence class*. A uniform line shift preserves the
        // ordering and therefore preserves every instance identity.
        std::sort(indexes.begin(), indexes.end(), [&](std::size_t lhs, std::size_t rhs) {
            const auto left_locations = ordered_locations(contributions[lhs]);
            const auto right_locations = ordered_locations(contributions[rhs]);
            if (left_locations != right_locations) return left_locations < right_locations;
            if (contributions[lhs].fingerprint != contributions[rhs].fingerprint) {
                return contributions[lhs].fingerprint < contributions[rhs].fingerprint;
            }
            return static_cast<int>(contributions[lhs].kind) <
                   static_cast<int>(contributions[rhs].kind);
        });

        for (std::size_t ordinal = 0; ordinal < indexes.size(); ++ordinal) {
            contributions[indexes[ordinal]].support_identity = stable_fingerprint(
                std::vector<std::string>{
                    "canonical-support-instance-v1",
                    base,
                    std::to_string(ordinal),
                });
        }
    }
}

bool support_identities_unique(const std::vector<CloneCluster> &contributions) {
    std::unordered_set<std::string> seen;
    seen.reserve(contributions.size() * 2);
    for (const auto &contribution : contributions) {
        if (!seen.insert(support_signature(contribution)).second) return false;
    }
    return true;
}

std::string supported_signature(const SupportedFinding &finding) {
    std::vector<std::string> parts{"supported-finding-v1", cluster_signature(finding.cluster)};
    auto support = finding.support;
    std::sort(support.begin(), support.end());
    support.erase(std::unique(support.begin(), support.end()), support.end());
    for (const auto &value : support) parts.push_back("I:" + value);
    return stable_fingerprint(parts);
}

std::string support_topology_signature(const SupportedFinding &finding) {
    std::vector<std::string> parts{"supported-topology-v1"};
    auto support = finding.support;
    std::sort(support.begin(), support.end());
    support.erase(std::unique(support.begin(), support.end()), support.end());
    for (const auto &value : support) parts.push_back("I:" + value);
    return stable_fingerprint(parts);
}

std::vector<SupportedFinding> fuse_supported(std::vector<CloneCluster> clusters) {
    std::sort(clusters.begin(), clusters.end(), [](const CloneCluster &a, const CloneCluster &b) {
        if (evidence_strength(a.kind) != evidence_strength(b.kind)) {
            return evidence_strength(a.kind) > evidence_strength(b.kind);
        }
        if (a.confidence != b.confidence) return a.confidence > b.confidence;
        if (a.estimated_removable_lines != b.estimated_removable_lines) {
            return a.estimated_removable_lines > b.estimated_removable_lines;
        }
        return cluster_order_less(a, b);
    });

    using BucketMap = std::unordered_map<std::size_t, std::vector<std::size_t>>;
    std::unordered_map<std::string, BucketMap> surface_index;
    std::vector<SupportedFinding> fused;
    fused.reserve(clusters.size());

    const auto register_finding = [&](std::size_t index, const CloneCluster &finding) {
        for (const auto &location : finding.locations) {
            if (location.line_end < location.line_begin) continue;
            const std::string path = normalized_path(location.path).string();
            const std::size_t first = location.line_begin / kFusionLineBucket;
            const std::size_t last = location.line_end / kFusionLineBucket;
            for (std::size_t bucket = first; bucket <= last; ++bucket) {
                surface_index[path][bucket].push_back(index);
                if (bucket == std::numeric_limits<std::size_t>::max()) break;
            }
        }
    };

    for (auto &candidate : clusters) {
        if (candidate.evidence_kinds.empty()) candidate.evidence_kinds.push_back(candidate.kind);
        const std::string candidate_support = support_signature(candidate);

        std::unordered_set<std::size_t> nearby;
        for (const auto &location : candidate.locations) {
            if (location.line_end < location.line_begin) continue;
            const std::string path = normalized_path(location.path).string();
            const auto file_it = surface_index.find(path);
            if (file_it == surface_index.end()) continue;
            const std::size_t first = location.line_begin / kFusionLineBucket;
            const std::size_t last = location.line_end / kFusionLineBucket;
            for (std::size_t bucket = first; bucket <= last; ++bucket) {
                const auto bucket_it = file_it->second.find(bucket);
                if (bucket_it != file_it->second.end()) {
                    nearby.insert(bucket_it->second.begin(), bucket_it->second.end());
                }
                if (bucket == std::numeric_limits<std::size_t>::max()) break;
            }
        }

        std::size_t kept_index = fused.size();
        for (const std::size_t index : nearby) {
            if (index < fused.size() && same_finding_surface(fused[index].cluster, candidate)) {
                kept_index = std::min(kept_index, index);
            }
        }

        if (kept_index == fused.size()) {
            SupportedFinding finding;
            finding.cluster = std::move(candidate);
            finding.support.push_back(candidate_support);
            fused.push_back(std::move(finding));
            register_finding(fused.size() - 1, fused.back().cluster);
            continue;
        }

        SupportedFinding &supported = fused[kept_index];
        CloneCluster &kept = supported.cluster;
        supported.support.push_back(candidate_support);
        append_unique(kept.evidence_kinds, candidate.kind);
        for (const auto kind : candidate.evidence_kinds) append_unique(kept.evidence_kinds, kind);
        for (const auto &signal : candidate.signals) append_unique(kept.signals, signal);
        for (const auto &risk : candidate.risk_flags) append_unique(kept.risk_flags, risk);
        for (const auto &role : candidate.semantic_roles) append_unique(kept.semantic_roles, role);

        for (const auto &incoming : candidate.locations) {
            auto existing = std::find_if(kept.locations.begin(), kept.locations.end(),
                                         [&](const CloneLocation &location) {
                return overlap_ratio(location, incoming) >= 0.65;
            });
            if (existing == kept.locations.end()) {
                kept.locations.push_back(incoming);
            } else if (normalized_path(existing->path) == normalized_path(incoming.path)) {
                existing->line_begin = std::min(existing->line_begin, incoming.line_begin);
                existing->line_end = std::max(existing->line_end, incoming.line_end);
            }
        }
        kept.estimated_removable_lines = std::max(
            kept.estimated_removable_lines, candidate.estimated_removable_lines);
        kept.confidence = std::min(0.995, std::max(kept.confidence, candidate.confidence) + 0.015);
        if (kept.evidence_kinds.size() > 1) {
            kept.concept_label = "multi-signal duplicate responsibility";
            append_unique(kept.signals, "evidence-fusion");
        }
        register_finding(kept_index, kept);
    }

    for (auto &finding : fused) {
        std::sort(finding.support.begin(), finding.support.end());
        finding.support.erase(std::unique(finding.support.begin(), finding.support.end()), finding.support.end());
    }
    return fused;
}

std::vector<CloneCluster> strip_support(const std::vector<SupportedFinding> &findings) {
    std::vector<CloneCluster> result;
    result.reserve(findings.size());
    for (const auto &finding : findings) result.push_back(finding.cluster);
    return result;
}

CloneKind checked_kind(int value) {
    if (value < static_cast<int>(CloneKind::exact) ||
        value > static_cast<int>(CloneKind::knowledge_candidate)) {
        throw std::runtime_error("invalid canonical cache clone kind");
    }
    return static_cast<CloneKind>(value);
}

void write_cluster(std::ostream &out, const CloneCluster &cluster) {
    out << "C " << static_cast<int>(cluster.kind) << ' ' << cluster.lines << ' '
        << cluster.estimated_removable_lines << ' ' << std::setprecision(17) << cluster.confidence << ' '
        << std::quoted(cluster.preview) << ' ' << std::quoted(cluster.concept_label) << ' '
        << std::quoted(cluster.fingerprint) << ' '
        << cluster.locations.size() << ' ' << cluster.evidence_kinds.size() << ' '
        << cluster.signals.size() << ' ' << cluster.risk_flags.size() << ' '
        << cluster.semantic_roles.size() << '\n';
    for (const auto &location : cluster.locations) {
        out << "L " << std::quoted(location.path.string()) << ' ' << location.line_begin << ' '
            << location.line_end << '\n';
    }
    for (const auto kind : cluster.evidence_kinds) out << "E " << static_cast<int>(kind) << '\n';
    for (const auto &value : cluster.signals) out << "S " << std::quoted(value) << '\n';
    for (const auto &value : cluster.risk_flags) out << "R " << std::quoted(value) << '\n';
    for (const auto &value : cluster.semantic_roles) out << "Q " << std::quoted(value) << '\n';
}

bool read_cluster(std::istream &in, CloneCluster &cluster) {
    std::string record;
    if (!(in >> record) || record != "C") return false;
    int kind = 0;
    std::size_t locations = 0;
    std::size_t evidence = 0;
    std::size_t signals = 0;
    std::size_t risks = 0;
    std::size_t roles = 0;
    if (!(in >> kind >> cluster.lines >> cluster.estimated_removable_lines >> cluster.confidence
          >> std::quoted(cluster.preview) >> std::quoted(cluster.concept_label)
          >> std::quoted(cluster.fingerprint)
          >> locations >> evidence >> signals >> risks >> roles)) return false;
    try { cluster.kind = checked_kind(kind); } catch (...) { return false; }
    if (locations > 100'000 || evidence > 32 || signals > 10'000 || risks > 10'000 || roles > 10'000) return false;
    for (std::size_t i = 0; i < locations; ++i) {
        CloneLocation location;
        std::string path;
        if (!(in >> record) || record != "L" ||
            !(in >> std::quoted(path) >> location.line_begin >> location.line_end)) return false;
        if (location.line_begin == 0 || location.line_end < location.line_begin) return false;
        location.path = path;
        cluster.locations.push_back(std::move(location));
    }
    for (std::size_t i = 0; i < evidence; ++i) {
        int value = 0;
        if (!(in >> record) || record != "E" || !(in >> value)) return false;
        try { cluster.evidence_kinds.push_back(checked_kind(value)); } catch (...) { return false; }
    }
    for (std::size_t i = 0; i < signals; ++i) {
        std::string value;
        if (!(in >> record) || record != "S" || !(in >> std::quoted(value))) return false;
        cluster.signals.push_back(std::move(value));
    }
    for (std::size_t i = 0; i < risks; ++i) {
        std::string value;
        if (!(in >> record) || record != "R" || !(in >> std::quoted(value))) return false;
        cluster.risk_flags.push_back(std::move(value));
    }
    for (std::size_t i = 0; i < roles; ++i) {
        std::string value;
        if (!(in >> record) || record != "Q" || !(in >> std::quoted(value))) return false;
        cluster.semantic_roles.push_back(std::move(value));
    }
    return true;
}

std::string snapshot_checksum_v2(const std::vector<SupportedFinding> &findings) {
    std::vector<std::string> parts{"canonical-transaction-v2"};
    for (const auto &finding : findings) parts.push_back(supported_signature(finding));
    std::sort(parts.begin() + 1, parts.end());
    return stable_fingerprint(parts);
}

std::string snapshot_checksum(const std::vector<CloneCluster> &contributions,
                              const std::vector<SupportedFinding> &findings) {
    std::vector<std::string> parts{"canonical-transaction-v3"};
    for (const auto &contribution : contributions) {
        parts.push_back("C:" + support_signature(contribution) + ":" + cluster_signature(contribution));
    }
    for (const auto &finding : findings) parts.push_back("F:" + supported_signature(finding));
    std::sort(parts.begin() + 1, parts.end());
    return stable_fingerprint(parts);
}

struct CanonicalSnapshotData {
    std::vector<CloneCluster> contributions;
    std::vector<SupportedFinding> findings;
    std::string checksum;
    bool has_raw_contributions{};
};

bool read_supported_findings(std::istream &in, std::size_t count,
                             std::vector<SupportedFinding> &loaded) {
    if (count > 1'000'000) return false;
    loaded.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        std::string record;
        std::size_t support_count = 0;
        if (!(in >> record) || record != "N" || !(in >> support_count) ||
            support_count == 0 || support_count > 10'000'000) return false;
        SupportedFinding finding;
        if (!read_cluster(in, finding.cluster)) return false;
        finding.support.reserve(support_count);
        for (std::size_t j = 0; j < support_count; ++j) {
            std::string support;
            if (!(in >> record) || record != "I" || !(in >> std::quoted(support))) return false;
            finding.support.push_back(std::move(support));
        }
        loaded.push_back(std::move(finding));
    }
    return true;
}

bool load_snapshot_data(const std::filesystem::path &path, CanonicalSnapshotData &snapshot) {
    std::ifstream in(path);
    if (!in) return false;
    std::string magic;
    std::getline(in, magic);
    std::string expected_checksum;
    if (magic == kSnapshotMagicV2) {
        std::size_t count = 0;
        if (!(in >> std::quoted(expected_checksum) >> count)) return false;
        CanonicalSnapshotData loaded;
        if (!read_supported_findings(in, count, loaded.findings)) return false;
        std::string trailing;
        if (in >> trailing) return false;
        if (snapshot_checksum_v2(loaded.findings) != expected_checksum) return false;
        loaded.checksum = expected_checksum;
        snapshot = std::move(loaded);
        return true;
    }
    if (magic != kSnapshotMagicV3) return false;

    std::size_t contribution_count = 0;
    std::size_t finding_count = 0;
    if (!(in >> std::quoted(expected_checksum) >> contribution_count >> finding_count) ||
        contribution_count > 10'000'000 || finding_count > 1'000'000) return false;

    CanonicalSnapshotData loaded;
    loaded.contributions.reserve(contribution_count);
    for (std::size_t i = 0; i < contribution_count; ++i) {
        std::string record;
        CloneCluster contribution;
        if (!(in >> record) || record != "A" || !(in >> std::quoted(contribution.support_identity))) return false;
        if (contribution.support_identity.empty() || !read_cluster(in, contribution)) return false;
        loaded.contributions.push_back(std::move(contribution));
    }
    if (!read_supported_findings(in, finding_count, loaded.findings)) return false;
    std::string trailing;
    if (in >> trailing) return false;
    if (snapshot_checksum(loaded.contributions, loaded.findings) != expected_checksum) return false;
    loaded.checksum = expected_checksum;
    loaded.has_raw_contributions = true;
    snapshot = std::move(loaded);
    return true;
}

bool load_snapshot(const std::filesystem::path &path,
                   std::vector<SupportedFinding> &findings) {
    CanonicalSnapshotData snapshot;
    if (!load_snapshot_data(path, snapshot)) return false;
    findings = std::move(snapshot.findings);
    return true;
}

bool save_snapshot(const std::filesystem::path &path,
                   const std::vector<CloneCluster> &contributions,
                   const std::vector<SupportedFinding> &findings) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) return false;
    auto temporary = path; temporary += ".tmp";
    const auto checksum = snapshot_checksum(contributions, findings);
    {
        std::ofstream out(temporary, std::ios::trunc);
        if (!out) return false;
        out << kSnapshotMagicV3 << '\n' << std::quoted(checksum) << ' '
            << contributions.size() << ' ' << findings.size() << '\n';
        for (const auto &contribution : contributions) {
            out << "A " << std::quoted(support_signature(contribution)) << '\n';
            write_cluster(out, contribution);
        }
        for (const auto &finding : findings) {
            out << "N " << finding.support.size() << '\n';
            write_cluster(out, finding.cluster);
            for (const auto &support : finding.support) out << "I " << std::quoted(support) << '\n';
        }
        if (!out) {
            out.close();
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

using BucketKey = std::string;

void add_cluster_buckets(const CloneCluster &cluster,
                         std::unordered_set<BucketKey> &buckets) {
    for (const auto &location : cluster.locations) {
        if (location.line_end < location.line_begin) continue;
        const std::string path = normalized_path(location.path).string();
        const std::size_t first = location.line_begin / kFusionLineBucket;
        const std::size_t last = location.line_end / kFusionLineBucket;
        for (std::size_t bucket = first; bucket <= last; ++bucket) {
            buckets.insert(path + "\x1f" + std::to_string(bucket));
            if (bucket == std::numeric_limits<std::size_t>::max()) break;
        }
    }
}


class DisjointSet {
public:
    explicit DisjointSet(std::size_t count) : parent_(count), rank_(count, 0) {
        std::iota(parent_.begin(), parent_.end(), std::size_t{0});
    }
    std::size_t find(std::size_t value) {
        if (parent_[value] != value) parent_[value] = find(parent_[value]);
        return parent_[value];
    }
    void unite(std::size_t a, std::size_t b) {
        a = find(a); b = find(b);
        if (a == b) return;
        if (rank_[a] < rank_[b]) std::swap(a, b);
        parent_[b] = a;
        if (rank_[a] == rank_[b]) ++rank_[a];
    }
private:
    std::vector<std::size_t> parent_;
    std::vector<unsigned char> rank_;
};

std::vector<std::vector<std::string>> support_components(
    const std::vector<CloneCluster> &contributions) {
    if (contributions.empty()) return {};
    DisjointSet sets(contributions.size());
    std::unordered_map<BucketKey, std::vector<std::size_t>> owners;
    for (std::size_t index = 0; index < contributions.size(); ++index) {
        std::unordered_set<BucketKey> buckets;
        add_cluster_buckets(contributions[index], buckets);
        std::unordered_set<std::size_t> nearby;
        for (const auto &bucket : buckets) {
            const auto found = owners.find(bucket);
            if (found != owners.end()) nearby.insert(found->second.begin(), found->second.end());
        }
        for (const auto previous : nearby) sets.unite(index, previous);
        for (const auto &bucket : buckets) owners[bucket].push_back(index);
    }
    std::unordered_map<std::size_t, std::vector<std::string>> grouped;
    for (std::size_t index = 0; index < contributions.size(); ++index) {
        grouped[sets.find(index)].push_back(support_signature(contributions[index]));
    }
    std::vector<std::vector<std::string>> result;
    result.reserve(grouped.size());
    for (auto &[_, values] : grouped) result.push_back(std::move(values));
    return result;
}

std::vector<SupportedFinding> differential_update(
    const std::vector<CloneCluster> &contributions,
    const std::vector<SupportedFinding> &previous,
    CanonicalMaintenanceStats &stats) {
    std::unordered_map<std::string, const CloneCluster *> current;
    current.reserve(contributions.size() * 2);
    for (const auto &contribution : contributions) {
        current.emplace(support_signature(contribution), &contribution);
    }

    std::unordered_set<std::string> previous_support;
    for (const auto &finding : previous) {
        previous_support.insert(finding.support.begin(), finding.support.end());
    }

    std::vector<bool> reusable(previous.size(), true);
    std::vector<SupportedFinding> refreshed(previous.size());
    std::unordered_set<std::string> dirty;
    const auto mark_dirty = [&](const std::string &support) {
        if (current.contains(support)) dirty.insert(support);
    };

    for (const auto &[support, cluster] : current) {
        (void)cluster;
        if (!previous_support.contains(support)) mark_dirty(support);
    }

    // Stable support identity intentionally survives harmless line-number drift.
    // Before retaining a previous finding, rematerialize that finding from its
    // current raw contributions. This refreshes physical locations/line spans while
    // reusing the previous support topology. If the same support no longer produces
    // exactly one finding, it is not safe to retain and joins the dirty closure.
    for (std::size_t i = 0; i < previous.size(); ++i) {
        std::vector<CloneCluster> support_now;
        support_now.reserve(previous[i].support.size());
        bool missing = false;
        for (const auto &support : previous[i].support) {
            const auto found = current.find(support);
            if (found == current.end()) {
                missing = true;
                break;
            }
            support_now.push_back(*found->second);
        }
        if (missing) {
            reusable[i] = false;
            ++stats.support_invalidations;
            for (const auto &survivor : previous[i].support) mark_dirty(survivor);
            continue;
        }

        auto materialized = fuse_supported(std::move(support_now));
        if (materialized.size() != 1 ||
            support_topology_signature(materialized.front()) != support_topology_signature(previous[i])) {
            reusable[i] = false;
            ++stats.support_invalidations;
            for (const auto &support : previous[i].support) mark_dirty(support);
            continue;
        }
        refreshed[i] = std::move(materialized.front());
    }

    // Compute the actual fusion closure rather than invalidating on coarse bucket
    // contact alone. Provisional dirty findings are rebuilt from dirty raw support;
    // a retained finding is invalidated only if the real fusion predicate says it
    // could merge with that dirty result. Its support then joins the dirty set and
    // the process repeats to a fixed point. The independent full-fusion oracle is
    // still the final authority over this optimization.
    bool changed = true;
    while (changed) {
        changed = false;
        std::vector<CloneCluster> dirty_contributions;
        dirty_contributions.reserve(dirty.size());
        for (const auto &support : dirty) {
            const auto found = current.find(support);
            if (found != current.end()) dirty_contributions.push_back(*found->second);
        }
        const auto provisional = fuse_supported(std::move(dirty_contributions));
        for (std::size_t i = 0; i < previous.size(); ++i) {
            if (!reusable[i]) continue;
            const bool interacts = std::any_of(provisional.begin(), provisional.end(),
                [&](const SupportedFinding &candidate) {
                    return same_finding_surface(refreshed[i].cluster, candidate.cluster);
                });
            if (!interacts) continue;
            reusable[i] = false;
            ++stats.support_invalidations;
            for (const auto &support : previous[i].support) mark_dirty(support);
            changed = true;
        }
    }

    std::unordered_set<std::string> consumed;
    std::vector<SupportedFinding> result;
    result.reserve(previous.size());
    for (std::size_t i = 0; i < previous.size(); ++i) {
        if (!reusable[i]) continue;
        result.push_back(std::move(refreshed[i]));
        consumed.insert(previous[i].support.begin(), previous[i].support.end());
        ++stats.findings_reused;
    }

    std::vector<CloneCluster> rebuild;
    rebuild.reserve(contributions.size());
    for (const auto &contribution : contributions) {
        const auto signature = support_signature(contribution);
        if (!consumed.contains(signature)) rebuild.push_back(contribution);
    }
    stats.contributions_reused = consumed.size();
    stats.contributions_rebuilt = rebuild.size();

    auto rebuilt = fuse_supported(std::move(rebuild));
    stats.findings_rebuilt = rebuilt.size();
    result.insert(result.end(),
                  std::make_move_iterator(rebuilt.begin()),
                  std::make_move_iterator(rebuilt.end()));
    return result;
}

} // namespace

std::vector<CloneCluster> canonicalize_findings(
    std::vector<CloneCluster> contributions,
    const std::filesystem::path &cache_directory,
    CanonicalMaintenanceStats &stats) {
    stats = {};
    uniquify_support_identities(contributions);
    stats.support_records.reserve(contributions.size());
    for (const auto &contribution : contributions) {
        DetectorContributionSupport record;
        record.support_identity = support_signature(contribution);
        record.kind = contribution.kind;
        std::set<std::string> seen_paths;
        for (const auto &location : contribution.locations) {
            const auto path = location.path.lexically_normal();
            if (seen_paths.insert(path.string()).second) record.source_paths.push_back(path);
        }
        record.semantic_roles = contribution.semantic_roles;
        std::sort(record.semantic_roles.begin(), record.semantic_roles.end());
        record.semantic_roles.erase(std::unique(record.semantic_roles.begin(), record.semantic_roles.end()),
                                    record.semantic_roles.end());
        stats.support_records.push_back(std::move(record));
    }
    stats.contributions = contributions.size();
    const auto components = support_components(contributions);
    stats.components = components.size();

    const bool unambiguous_support = support_identities_unique(contributions);

    std::vector<SupportedFinding> previous;
    const auto project_root = cache_directory.empty()
        ? std::filesystem::path{}
        : cache_directory.parent_path().parent_path().parent_path();
    const auto snapshot_path = cache_directory.empty()
        ? std::filesystem::path{}
        : current_canonical_generation_path(project_root);
    const bool transaction_managed = !cache_directory.empty() &&
        load_current_intelligence_manifest(project_root).has_value();
    if (unambiguous_support && !snapshot_path.empty() && load_snapshot(snapshot_path, previous)) {
        stats.snapshot_loaded = true;
    }

    std::vector<SupportedFinding> maintained;
    if (stats.snapshot_loaded) {
        maintained = differential_update(contributions, previous, stats);
    } else {
        maintained = fuse_supported(contributions);
        stats.contributions_rebuilt = contributions.size();
        stats.findings_rebuilt = maintained.size();
    }

    std::unordered_set<std::string> reused_support;
    if (stats.snapshot_loaded) {
        std::unordered_set<std::string> prior_output;
        for (const auto &finding : previous) prior_output.insert(support_topology_signature(finding));
        for (const auto &finding : maintained) {
            if (!prior_output.contains(support_topology_signature(finding))) continue;
            reused_support.insert(finding.support.begin(), finding.support.end());
        }
    }
    for (const auto &component : components) {
        const bool reused = !component.empty() && std::all_of(component.begin(), component.end(),
            [&](const std::string &support) { return reused_support.contains(support); });
        if (reused) ++stats.components_reused;
        else ++stats.components_rebuilt;
    }

    stats.transaction_fingerprint = snapshot_checksum(contributions, maintained);
    if (unambiguous_support && !cache_directory.empty()) {
        stats.generation = stats.transaction_fingerprint + ".idx";
        const auto generation_path = canonical_generation_directory(project_root) / stats.generation;
        CanonicalSnapshotData installed;
        const bool generation_valid = load_snapshot_data(generation_path, installed) &&
            installed.has_raw_contributions && installed.checksum == stats.transaction_fingerprint;
        if (!generation_valid) {
            if (!save_snapshot(generation_path, contributions, maintained)) {
                throw std::runtime_error("cannot install dryc canonical generation");
            }
            stats.snapshot_written = true;
        }
        transaction_fault_point("after-canonical-generation");
        if (!transaction_managed) {
            const auto legacy = state_directory(project_root) / "cache" / "canonical-v7" / "current.idx";
            (void)save_snapshot(legacy, contributions, maintained);
        }
    }
    return strip_support(maintained);
}

std::vector<CloneCluster> canonicalize_findings_reference(
    std::vector<CloneCluster> contributions,
    CanonicalMaintenanceStats &stats) {
    stats = {};
    uniquify_support_identities(contributions);
    stats.support_records.reserve(contributions.size());
    for (const auto &contribution : contributions) {
        DetectorContributionSupport record;
        record.support_identity = support_signature(contribution);
        record.kind = contribution.kind;
        std::set<std::string> seen_paths;
        for (const auto &location : contribution.locations) {
            const auto path = location.path.lexically_normal();
            if (seen_paths.insert(path.string()).second) record.source_paths.push_back(path);
        }
        record.semantic_roles = contribution.semantic_roles;
        std::sort(record.semantic_roles.begin(), record.semantic_roles.end());
        record.semantic_roles.erase(std::unique(record.semantic_roles.begin(), record.semantic_roles.end()),
                                    record.semantic_roles.end());
        stats.support_records.push_back(std::move(record));
    }
    stats.contributions = contributions.size();
    stats.components = contributions.empty() ? 0 : 1;
    auto maintained = fuse_supported(contributions);
    stats.contributions_rebuilt = stats.contributions;
    stats.findings_rebuilt = maintained.size();
    stats.components_rebuilt = maintained.empty() ? 0 : 1;
    stats.transaction_fingerprint = snapshot_checksum(contributions, maintained);
    return strip_support(maintained);
}

std::optional<CanonicalReplaySnapshot> load_current_canonical_replay(
    const std::filesystem::path &root) {
    const auto path = current_canonical_generation_path(root);
    CanonicalSnapshotData snapshot;
    if (path.empty() || !load_snapshot_data(path, snapshot) || !snapshot.has_raw_contributions) {
        return std::nullopt;
    }
    CanonicalReplaySnapshot replay;
    replay.generation = path.filename().string();
    replay.transaction_fingerprint = snapshot.checksum;
    replay.contributions = std::move(snapshot.contributions);
    replay.findings = strip_support(snapshot.findings);
    replay.support_records.reserve(replay.contributions.size());
    for (const auto &contribution : replay.contributions) {
        DetectorContributionSupport record;
        record.support_identity = support_signature(contribution);
        record.kind = contribution.kind;
        std::set<std::string> seen_paths;
        for (const auto &location : contribution.locations) {
            const auto normalized = location.path.lexically_normal();
            if (seen_paths.insert(normalized.string()).second) record.source_paths.push_back(normalized);
        }
        record.semantic_roles = contribution.semantic_roles;
        std::sort(record.semantic_roles.begin(), record.semantic_roles.end());
        record.semantic_roles.erase(std::unique(record.semantic_roles.begin(), record.semantic_roles.end()),
                                    record.semantic_roles.end());
        replay.support_records.push_back(std::move(record));
    }
    return replay;
}

bool validate_canonical_generation(const std::filesystem::path &path) {
    CanonicalSnapshotData snapshot;
    return load_snapshot_data(path, snapshot);
}

} // namespace dryc
