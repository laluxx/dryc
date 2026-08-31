#pragma once

#include "dryc/cli.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace dryc {

struct ConfigurationOrigin {
    std::string key;
    std::string value;
    std::string source;
};

struct ConfigurationEnvironmentSpec {
    std::string name;
    std::string key;
    std::string description;
};

[[nodiscard]] const std::vector<ConfigurationEnvironmentSpec> &configuration_environment_specs();

struct EffectiveConfiguration {
    std::string schema{"dryc.configuration.v3"};
    std::filesystem::path project_root;
    std::filesystem::path settings_path;
    bool settings_loaded{};
    std::vector<ConfigurationOrigin> origins;
};

[[nodiscard]] EffectiveConfiguration apply_configuration(CliOptions &options);
[[nodiscard]] std::string effective_configuration_json(const CliOptions &options,
                                                       const EffectiveConfiguration &configuration);
void write_default_settings(const std::filesystem::path &root,
                            const std::filesystem::path &explicit_path = {},
                            bool force = false);

} // namespace dryc
