#include "dryc/inspect.hpp"

#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string_view>

namespace dryc {
namespace {

std::filesystem::path project_root(const std::filesystem::path &root) {
    return std::filesystem::is_regular_file(root) ? root.parent_path() : root;
}

std::filesystem::path resolve_location(const std::filesystem::path &root,
                                       const std::filesystem::path &path) {
    if (path.is_absolute() || std::filesystem::exists(path)) return path;
    const auto candidate = project_root(root) / path;
    return std::filesystem::exists(candidate) ? candidate : path;
}

std::string escape_json(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char ch : text) {
        switch (ch) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(ch); break;
        }
    }
    return out;
}

SourceFragment load_fragment(const std::filesystem::path &root,
                             const CloneLocation &location,
                             std::size_t context_lines) {
    SourceFragment fragment;
    fragment.location = location;
    fragment.resolved_path = resolve_location(root, location.path);

    std::ifstream input(fragment.resolved_path);
    if (!input) return fragment;

    const std::size_t begin = location.line_begin > context_lines
        ? location.line_begin - context_lines : 1;
    const std::size_t end = location.line_end + context_lines;

    std::string line;
    std::size_t number = 0;
    while (std::getline(input, line)) {
        ++number;
        if (number < begin) continue;
        if (number > end) break;
        fragment.lines.push_back(SourceLine{
            number,
            line,
            number >= location.line_begin && number <= location.line_end,
        });
    }
    return fragment;
}

} // namespace

FindingInspection inspect_finding(const std::filesystem::path &root,
                                  const CloneCluster &finding,
                                  std::size_t context_lines) {
    FindingInspection inspection;
    inspection.finding = finding;
    inspection.fragments.reserve(finding.locations.size());
    for (const auto &location : finding.locations) {
        inspection.fragments.push_back(load_fragment(root, location, context_lines));
    }
    return inspection;
}

std::string inspection_json(const FindingInspection &inspection) {
    std::ostringstream out;
    out << "{\n  \"schema\": \"dryc.inspection.v1\",\n"
        << "  \"finding_id\": " << inspection.finding.id << ",\n"
        << "  \"fingerprint\": \"" << escape_json(inspection.finding.fingerprint) << "\",\n"
        << "  \"correspondence_key\": \""
        << escape_json(inspection.finding.correspondence_key) << "\",\n"
        << "  \"fragments\": [\n";
    for (std::size_t i = 0; i < inspection.fragments.size(); ++i) {
        const auto &fragment = inspection.fragments[i];
        out << "    {\"path\":\"" << escape_json(fragment.resolved_path.string())
            << "\",\"line_begin\":" << fragment.location.line_begin
            << ",\"line_end\":" << fragment.location.line_end
            << ",\"lines\":[";
        for (std::size_t j = 0; j < fragment.lines.size(); ++j) {
            const auto &line = fragment.lines[j];
            if (j) out << ',';
            out << "{\"number\":" << line.number
                << ",\"inside_finding\":" << (line.inside_finding ? "true" : "false")
                << ",\"text\":\"" << escape_json(line.text) << "\"}";
        }
        out << "]}";
        if (i + 1 != inspection.fragments.size()) out << ',';
        out << '\n';
    }
    out << "  ]\n}";
    return out.str();
}

} // namespace dryc
