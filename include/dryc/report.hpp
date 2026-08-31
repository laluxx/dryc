#pragma once

#include "dryc/model.hpp"

#include <string>

namespace dryc {

[[nodiscard]] std::string report_json(const ScanReport &report);
[[nodiscard]] std::string analysis_settings_json(const AnalysisSettings &settings);
[[nodiscard]] std::string dependency_graph_json(const ScanReport &report, bool include_system = false);
[[nodiscard]] std::string kind_name(CloneKind kind);
[[nodiscard]] std::string backend_name(AnalysisBackend backend);

} // namespace dryc
