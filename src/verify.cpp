#include "dryc/verify.hpp"

#include "dryc/state.hpp"

#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string_view>
#ifndef _WIN32
#include <sys/wait.h>
#endif

namespace dryc {
namespace {

std::filesystem::path project_root(const std::filesystem::path &root) {
    if (std::filesystem::is_regular_file(root)) return root.parent_path();
    return root;
}

std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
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

std::string now_utc() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t value = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &value);
#else
    gmtime_r(&value, &tm);
#endif
    std::ostringstream out;
    out << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}

std::string evidence_id_now() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t value = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &value);
#else
    gmtime_r(&value, &tm);
#endif
    const auto micros = std::chrono::duration_cast<std::chrono::microseconds>(
        now.time_since_epoch()).count() % 1000000;
    std::ostringstream out;
    out << std::put_time(&tm, "%Y%m%dT%H%M%S") << '-'
        << std::setw(6) << std::setfill('0') << micros << 'Z';
    return out.str();
}

std::string shell_quote(const std::filesystem::path &path) {
#ifdef _WIN32
    std::string value = path.string();
    std::string out = "\"";
    for (const char ch : value) {
        if (ch == '"') out += "\"\"";
        else out.push_back(ch);
    }
    out.push_back('"');
    return out;
#else
    std::string out = "'";
    for (const char ch : path.string()) {
        if (ch == '\'') out += "'\\''";
        else out.push_back(ch);
    }
    out.push_back('\'');
    return out;
#endif
}

CommandResult run_command(const std::filesystem::path &root,
                          const VerificationCommand &command) {
    CommandResult result;
    result.name = command.name;
    result.command = command.command;

#ifdef _WIN32
    const std::string wrapped = "cd /d " + shell_quote(project_root(root)) + " && (" +
                                command.command + ") 2>&1";
#else
    const std::string wrapped = "cd " + shell_quote(project_root(root)) + " && (" +
                                command.command + ") 2>&1";
#endif
    const auto started = std::chrono::steady_clock::now();
#ifdef _WIN32
    FILE *pipe = ::_popen(wrapped.c_str(), "r");
#else
    FILE *pipe = ::popen(wrapped.c_str(), "r");
#endif
    if (!pipe) {
        result.exit_code = 127;
        result.output_tail = "unable to start verification command";
        return result;
    }

    std::string output;
    std::array<char, 4096> buffer{};
    while (std::fgets(buffer.data(), static_cast<int>(buffer.size()), pipe)) {
        output += buffer.data();
        constexpr std::size_t max_capture = 32 * 1024;
        if (output.size() > max_capture) {
            output.erase(0, output.size() - max_capture);
        }
    }
#ifdef _WIN32
    const int status = ::_pclose(pipe);
#else
    const int status = ::pclose(pipe);
#endif
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started);
    result.duration_ms = elapsed.count();
#if defined(WIFEXITED)
#ifdef _WIN32
    result.exit_code = status;
#else
    result.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128;
#endif
#else
    result.exit_code = status;
#endif
    result.passed = result.exit_code == 0;
    result.output_tail = trim(std::move(output));
    return result;
}

VerificationLevel level_for(const std::vector<CommandResult> &commands) {
    bool build = false;
    bool tests = false;
    for (const auto &command : commands) {
        if (!command.passed) continue;
        if (command.name == "build") build = true;
        if (command.name == "test" || command.name == "tests") tests = true;
    }
    if (tests) return VerificationLevel::test_verified;
    if (build) return VerificationLevel::build_verified;
    return VerificationLevel::observed;
}

} // namespace

VerificationConfig load_verification_config(const std::filesystem::path &root) {
    VerificationConfig config;
    config.path = state_directory(root) / "config";
    std::ifstream input(config.path);
    if (!input) return config;

    std::string line;
    while (std::getline(input, line)) {
        line = trim(std::move(line));
        if (line.empty() || line[0] == '#') continue;
        const auto equals = line.find('=');
        if (equals == std::string::npos) continue;
        std::string name = trim(line.substr(0, equals));
        std::string command = trim(line.substr(equals + 1));
        if (!name.empty() && !command.empty()) {
            config.commands.push_back({std::move(name), std::move(command)});
        }
    }
    return config;
}

VerificationConfig suggest_verification_config(const std::filesystem::path &root) {
    VerificationConfig config;
    const auto base = project_root(root);
    config.path = state_directory(root) / "config";

    static constexpr const char *build_dirs[] = {"build", "out", "cmake-build-debug"};
    for (const char *name : build_dirs) {
        if (std::filesystem::is_directory(base / name)) {
            config.commands.push_back({"build", "cmake --build " + std::string(name)});
            config.commands.push_back({"test", "ctest --test-dir " + std::string(name) + " --output-on-failure"});
            return config;
        }
    }
    if (std::filesystem::exists(base / "CMakeLists.txt")) {
        config.commands.push_back({"build", "cmake -S . -B build && cmake --build build"});
        config.commands.push_back({"test", "ctest --test-dir build --output-on-failure"});
    } else if (std::filesystem::exists(base / "Makefile") || std::filesystem::exists(base / "makefile")) {
        config.commands.push_back({"build", "make"});
        config.commands.push_back({"test", "make test"});
    }
    return config;
}

void write_verification_config(const VerificationConfig &config) {
    if (config.path.empty()) throw std::runtime_error("verification config path is empty");
    std::filesystem::create_directories(config.path.parent_path());
    std::ofstream output(config.path, std::ios::trunc);
    if (!output) throw std::runtime_error("cannot write " + config.path.string());
    output << "# dryc verification contract\n"
           << "# Commands run from the project root, in order. Edit freely.\n";
    for (const auto &command : config.commands) {
        output << command.name << " = " << command.command << '\n';
    }
}

VerificationRun run_verification(const std::filesystem::path &root,
                                 const VerificationConfig &config) {
    VerificationRun run;
    run.evidence_id = evidence_id_now();
    run.created_utc = now_utc();
    run.root = std::filesystem::absolute(project_root(root)).lexically_normal();
    if (config.commands.empty()) return run;

    run.passed = true;
    for (const auto &command : config.commands) {
        auto result = run_command(run.root, command);
        run.passed = run.passed && result.passed;
        run.commands.push_back(std::move(result));
        if (!run.commands.back().passed) break;
    }
    run.level = level_for(run.commands);
    return run;
}

void save_evidence(const VerificationRun &run) {
    const auto directory = state_directory(run.root) / "evidence";
    std::filesystem::create_directories(directory);
    const auto path = directory / (run.evidence_id + ".json");
    std::ofstream output(path, std::ios::trunc);
    if (!output) throw std::runtime_error("cannot write evidence: " + path.string());
    output << verification_json(run) << '\n';
}

void save_gate_evidence(const GateResult &result) {
    if (result.verification.evidence_id.empty() || result.verification.root.empty()) return;
    const auto directory = state_directory(result.verification.root) / "evidence";
    std::filesystem::create_directories(directory);
    const auto path = directory / (result.verification.evidence_id + ".gate.json");
    std::ofstream output(path, std::ios::trunc);
    if (!output) throw std::runtime_error("cannot write gate evidence: " + path.string());
    output << gate_json(result) << '\n';
}

std::string verification_json(const VerificationRun &run) {
    std::ostringstream out;
    out << "{\n"
        << "  \"schema\": \"" << escape_json(run.schema) << "\",\n"
        << "  \"evidence_id\": \"" << escape_json(run.evidence_id) << "\",\n"
        << "  \"created_utc\": \"" << escape_json(run.created_utc) << "\",\n"
        << "  \"root\": \"" << escape_json(run.root.string()) << "\",\n"
        << "  \"status\": \"" << (run.passed ? "pass" : "fail") << "\",\n"
        << "  \"level\": \"" << verification_level_name(run.level) << "\",\n"
        << "  \"commands\": [\n";
    for (std::size_t i = 0; i < run.commands.size(); ++i) {
        const auto &command = run.commands[i];
        out << "    {\"name\":\"" << escape_json(command.name)
            << "\",\"command\":\"" << escape_json(command.command)
            << "\",\"status\":\"" << (command.passed ? "pass" : "fail")
            << "\",\"exit_code\":" << command.exit_code
            << ",\"duration_ms\":" << command.duration_ms
            << ",\"output_tail\":\"" << escape_json(command.output_tail) << "\"}";
        if (i + 1 != run.commands.size()) out << ',';
        out << '\n';
    }
    out << "  ]\n}";
    return out.str();
}

std::string gate_json(const GateResult &result) {
    std::ostringstream out;
    out << "{\n"
        << "  \"schema\": \"dryc.gate.v1\",\n"
        << "  \"status\": \"" << (result.passed ? "pass" : "fail") << "\",\n"
        << "  \"guard\": " << guard_json(result.guard) << ",\n"
        << "  \"verification\": " << verification_json(result.verification) << "\n"
        << '}';
    return out.str();
}

} // namespace dryc
