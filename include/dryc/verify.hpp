#pragma once

#include "dryc/evidence.hpp"
#include "dryc/state.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace dryc {

struct VerificationCommand {
    std::string name;
    std::string command;
};

struct VerificationConfig {
    std::filesystem::path path;
    std::vector<VerificationCommand> commands;
};

struct CommandResult {
    std::string name;
    std::string command;
    bool passed{};
    int exit_code{};
    long long duration_ms{};
    std::string output_tail;
};

struct VerificationRun {
    std::string schema{"dryc.evidence.v1"};
    std::string evidence_id;
    std::string created_utc;
    std::filesystem::path root;
    VerificationLevel level{VerificationLevel::observed};
    bool passed{};
    std::vector<CommandResult> commands;
};

struct GateResult {
    GuardResult guard;
    VerificationRun verification;
    bool passed{};
};

[[nodiscard]] VerificationConfig load_verification_config(const std::filesystem::path &root);
[[nodiscard]] VerificationConfig suggest_verification_config(const std::filesystem::path &root);
void write_verification_config(const VerificationConfig &config);
[[nodiscard]] VerificationRun run_verification(const std::filesystem::path &root,
                                               const VerificationConfig &config);
void save_evidence(const VerificationRun &run);
void save_gate_evidence(const GateResult &result);
[[nodiscard]] std::string verification_json(const VerificationRun &run);
[[nodiscard]] std::string gate_json(const GateResult &result);

} // namespace dryc
