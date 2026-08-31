#include "dryc/transaction.hpp"

#include "dryc/fingerprint.hpp"
#include "dryc/state.hpp"

#include <cstdlib>
#include <cerrno>
#include <cstring>
#include <chrono>
#include <thread>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <vector>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace dryc {
namespace {
constexpr std::string_view kManifestMagicV1 = "DRYC_INTELLIGENCE_TRANSACTION_V1";
constexpr std::string_view kManifestMagicV2 = "DRYC_INTELLIGENCE_TRANSACTION_V2";
std::filesystem::path current_pointer_path(const std::filesystem::path &root) {
    return intelligence_directory(root) / "current";
}
std::string manifest_body(const IntelligenceManifest &manifest) {
    std::ostringstream out;
    out << "transaction " << std::quoted(manifest.transaction_id) << '\n'
        << "parent " << std::quoted(manifest.parent_transaction_id) << '\n'
        << "source " << std::quoted(manifest.source_tree_fingerprint) << '\n'
        << "analysis " << std::quoted(manifest.analysis_fingerprint) << '\n'
        << "retrieval " << std::quoted(manifest.retrieval_generation) << '\n'
        << "canonical " << std::quoted(manifest.canonical_generation) << '\n'
        << "graph " << std::quoted(manifest.graph_generation) << '\n'
        << "evidence " << std::quoted(manifest.evidence_generation) << '\n';
    return out.str();
}
std::string manifest_checksum(std::string_view body) {
    return stable_fingerprint(std::vector<std::string>{"project-intelligence-manifest-v2", std::string(body)});
}
bool safe_generation_name(const std::string &name) {
    return !name.empty() && name.find('/') == std::string::npos && name.find('\\') == std::string::npos && name != "." && name != "..";
}
std::optional<IntelligenceManifest> load_manifest_file(const std::filesystem::path &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::string magic; std::getline(in, magic);
    const bool v2 = magic == kManifestMagicV2;
    const bool v1 = magic == kManifestMagicV1;
    if (!v1 && !v2) return std::nullopt;
    std::string expected; if (!(in >> std::quoted(expected))) return std::nullopt;
    in.get();
    const std::string body((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const std::string checksum = v2
        ? manifest_checksum(body)
        : stable_fingerprint(std::vector<std::string>{"project-intelligence-manifest-v1", body});
    if (checksum != expected) return std::nullopt;
    IntelligenceManifest manifest;
    manifest.schema = v2 ? "dryc.project-intelligence-transaction.v2" : "dryc.project-intelligence-transaction.v1";
    std::istringstream parser(body); std::string key;
    while (parser >> key) {
        if (key == "transaction") parser >> std::quoted(manifest.transaction_id);
        else if (key == "parent" && v2) parser >> std::quoted(manifest.parent_transaction_id);
        else if (key == "source") parser >> std::quoted(manifest.source_tree_fingerprint);
        else if (key == "analysis") parser >> std::quoted(manifest.analysis_fingerprint);
        else if (key == "retrieval") parser >> std::quoted(manifest.retrieval_generation);
        else if (key == "canonical") parser >> std::quoted(manifest.canonical_generation);
        else if (key == "graph") parser >> std::quoted(manifest.graph_generation);
        else if (key == "evidence") parser >> std::quoted(manifest.evidence_generation);
        else return std::nullopt;
        if (!parser) return std::nullopt;
    }
    if (!safe_generation_name(manifest.transaction_id) || !safe_generation_name(manifest.graph_generation)) return std::nullopt;
    if (!manifest.parent_transaction_id.empty() && !safe_generation_name(manifest.parent_transaction_id)) return std::nullopt;
    if (!manifest.retrieval_generation.empty() && !safe_generation_name(manifest.retrieval_generation)) return std::nullopt;
    if (!manifest.canonical_generation.empty() && !safe_generation_name(manifest.canonical_generation)) return std::nullopt;
    if (!manifest.evidence_generation.empty() && !safe_generation_name(manifest.evidence_generation)) return std::nullopt;
    return manifest;
}

#ifdef _WIN32
std::string windows_error_message(DWORD code) {
    LPSTR message = nullptr;
    const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                        FORMAT_MESSAGE_IGNORE_INSERTS;
    const DWORD count = ::FormatMessageA(flags, nullptr, code, 0,
                                         reinterpret_cast<LPSTR>(&message), 0, nullptr);
    std::string result = count != 0 && message != nullptr
        ? std::string(message, static_cast<std::size_t>(count))
        : "Win32 error " + std::to_string(code);
    if (message != nullptr) ::LocalFree(message);
    while (!result.empty() && (result.back() == '\r' || result.back() == '\n')) result.pop_back();
    return result;
}

HANDLE open_windows_path(const std::filesystem::path &path, DWORD access, DWORD flags) {
    const HANDLE handle = ::CreateFileW(path.c_str(), access,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        nullptr, OPEN_EXISTING, flags, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        const DWORD error = ::GetLastError();
        throw std::runtime_error("cannot open durable transaction path " + path.string() +
                                 ": " + windows_error_message(error));
    }
    return handle;
}

void sync_file(const std::filesystem::path &path) {
    const HANDLE handle = open_windows_path(path, GENERIC_READ | GENERIC_WRITE,
                                            FILE_ATTRIBUTE_NORMAL);
    if (::FlushFileBuffers(handle) == 0) {
        const DWORD error = ::GetLastError();
        ::CloseHandle(handle);
        throw std::runtime_error("cannot FlushFileBuffers durable transaction file " +
                                 path.string() + ": " + windows_error_message(error));
    }
    ::CloseHandle(handle);
}

void sync_directory(const std::filesystem::path &path) {
    // Directory FlushFileBuffers support varies across Windows filesystems. The
    // visibility switch itself uses MOVEFILE_WRITE_THROUGH below, which is the
    // metadata durability barrier. Open the directory so invalid paths still
    // fail closed, but do not overclaim unsupported directory fsync.
    const HANDLE handle = open_windows_path(path, FILE_READ_ATTRIBUTES,
                                            FILE_FLAG_BACKUP_SEMANTICS);
    ::CloseHandle(handle);
}

void atomic_replace(const std::filesystem::path &source,
                    const std::filesystem::path &destination) {
    if (::MoveFileExW(source.c_str(), destination.c_str(),
                      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == 0) {
        const DWORD error = ::GetLastError();
        throw std::runtime_error("cannot atomically replace project-intelligence state: " +
                                 windows_error_message(error));
    }
}
#else
void sync_file(const std::filesystem::path &path) {
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) throw std::runtime_error("cannot open durable transaction file " + path.string() + ": " + std::strerror(errno));
    const int result = ::fsync(fd);
    const int saved = errno;
    ::close(fd);
    if (result != 0) throw std::runtime_error("cannot fsync durable transaction file " + path.string() + ": " + std::strerror(saved));
}

void sync_directory(const std::filesystem::path &path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY);
    if (fd < 0) throw std::runtime_error("cannot open durable transaction directory " + path.string() + ": " + std::strerror(errno));
    const int result = ::fsync(fd);
    const int saved = errno;
    ::close(fd);
    if (result != 0) throw std::runtime_error("cannot fsync durable transaction directory " + path.string() + ": " + std::strerror(saved));
}

void atomic_replace(const std::filesystem::path &source,
                    const std::filesystem::path &destination) {
    std::error_code ec;
    std::filesystem::rename(source, destination, ec);
    if (ec) throw std::runtime_error("cannot atomically replace project-intelligence state: " + ec.message());
}
#endif

void sync_generation(const std::filesystem::path &path) {
    if (path.empty()) return;
    sync_file(path);
    sync_directory(path.parent_path());
}

} // namespace

IntelligenceWriteLock::IntelligenceWriteLock(const std::filesystem::path &root) {
    path_ = intelligence_directory(root) / "writer.lock";
    std::error_code ec;
    std::filesystem::create_directories(path_.parent_path(), ec);
    if (ec) throw std::runtime_error("cannot create project-intelligence lock directory");
#ifdef _WIN32
    const HANDLE handle = ::CreateFileW(path_.c_str(), GENERIC_READ | GENERIC_WRITE,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                                        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("cannot open project-intelligence writer lock: " +
                                 windows_error_message(::GetLastError()));
    }
    OVERLAPPED overlapped{};
    if (::LockFileEx(handle, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                     0, MAXDWORD, MAXDWORD, &overlapped) == 0) {
        const DWORD error = ::GetLastError();
        ::CloseHandle(handle);
        if (error == ERROR_LOCK_VIOLATION || error == ERROR_IO_PENDING) {
            throw std::runtime_error("another dryc writer is committing project intelligence");
        }
        throw std::runtime_error("cannot acquire project-intelligence writer lock: " +
                                 windows_error_message(error));
    }
    native_handle_ = reinterpret_cast<std::intptr_t>(handle);
#else
    const int descriptor = ::open(path_.c_str(), O_CREAT | O_RDWR, 0666);
    if (descriptor < 0) throw std::runtime_error("cannot open project-intelligence writer lock");
    if (::flock(descriptor, LOCK_EX | LOCK_NB) != 0) {
        const int saved = errno;
        ::close(descriptor);
        if (saved == EWOULDBLOCK || saved == EAGAIN) {
            throw std::runtime_error("another dryc writer is committing project intelligence");
        }
        throw std::runtime_error("cannot acquire project-intelligence writer lock: " + std::string(std::strerror(saved)));
    }
    native_handle_ = descriptor;
#endif
}

IntelligenceWriteLock::~IntelligenceWriteLock() {
#ifdef _WIN32
    if (native_handle_ != -1) {
        const HANDLE handle = reinterpret_cast<HANDLE>(native_handle_);
        OVERLAPPED overlapped{};
        (void)::UnlockFileEx(handle, 0, MAXDWORD, MAXDWORD, &overlapped);
        ::CloseHandle(handle);
    }
#else
    if (native_handle_ >= 0) {
        const int descriptor = static_cast<int>(native_handle_);
        (void)::flock(descriptor, LOCK_UN);
        ::close(descriptor);
    }
#endif
}

const char *transaction_durability_status() {
#ifdef _WIN32
    return "Windows LockFileEx + FlushFileBuffers + MoveFileExW(REPLACE_EXISTING,WRITE_THROUGH) commit barrier";
#else
    return "POSIX flock + fsync(file,parent-directory) commit barrier";
#endif
}

std::filesystem::path intelligence_directory(const std::filesystem::path &root) { return state_directory(root) / "intelligence-v1"; }
std::filesystem::path retrieval_generation_directory(const std::filesystem::path &root) { return state_directory(root) / "cache" / "retrieval-v2"; }
std::filesystem::path canonical_generation_directory(const std::filesystem::path &root) { return state_directory(root) / "cache" / "canonical-v9"; }
std::filesystem::path graph_generation_directory(const std::filesystem::path &root) { return state_directory(root) / "graph-v6"; }
std::filesystem::path transaction_evidence_directory(const std::filesystem::path &root) { return state_directory(root) / "transactions-v2"; }
std::optional<IntelligenceManifest> load_current_intelligence_manifest(const std::filesystem::path &root) {
    std::ifstream pointer(current_pointer_path(root)); std::string generation;
    if (!pointer || !std::getline(pointer, generation) || !safe_generation_name(generation)) return std::nullopt;
    return load_manifest_file(intelligence_directory(root) / generation);
}
std::optional<IntelligenceManifest> load_intelligence_manifest_file(const std::filesystem::path &path) {
    return load_manifest_file(path);
}
std::filesystem::path current_retrieval_generation_path(const std::filesystem::path &root) {
    if (const auto m = load_current_intelligence_manifest(root); m && !m->retrieval_generation.empty()) return retrieval_generation_directory(root) / m->retrieval_generation;
    return state_directory(root) / "cache" / "retrieval-v1" / "current.idx";
}
std::filesystem::path current_canonical_generation_path(const std::filesystem::path &root) {
    if (const auto m = load_current_intelligence_manifest(root); m && !m->canonical_generation.empty()) {
        const auto current = canonical_generation_directory(root) / m->canonical_generation;
        if (std::filesystem::exists(current)) return current;
        // Cycle 16 manifests named canonical-v8 generations without recording
        // the store version. Keep them readable during the one-way v9 migration.
        const auto legacy_v8 = state_directory(root) / "cache" / "canonical-v8" / m->canonical_generation;
        if (std::filesystem::exists(legacy_v8)) return legacy_v8;
        return current;
    }
    return state_directory(root) / "cache" / "canonical-v7" / "current.idx";
}
std::filesystem::path current_transaction_graph_path(const std::filesystem::path &root) {
    if (const auto m = load_current_intelligence_manifest(root); m) {
        const auto current = graph_generation_directory(root) / m->graph_generation;
        if (std::filesystem::exists(current)) return current;
        const auto legacy_v5 = state_directory(root) / "graph-v5" / m->graph_generation;
        if (std::filesystem::exists(legacy_v5)) return legacy_v5;
        const auto legacy_v4 = state_directory(root) / "graph-v4" / m->graph_generation;
        if (std::filesystem::exists(legacy_v4)) return legacy_v4;
        const auto legacy_v3 = state_directory(root) / "graph-v3" / m->graph_generation;
        if (std::filesystem::exists(legacy_v3)) return legacy_v3;
        return current;
    }
    return {};
}
void transaction_fault_point(std::string_view point) {
    const char *requested = std::getenv("DRYC_FAULT_INJECT");
    if (requested && point == requested) {
        const char *mode = std::getenv("DRYC_FAULT_MODE");
        if (mode && std::string_view(mode) == "exit") std::_Exit(86);
        if (mode && std::string_view(mode) == "pause") {
            if (const char *ready = std::getenv("DRYC_FAULT_READY_FILE"); ready && *ready) {
                std::ofstream signal(ready, std::ios::trunc);
                signal << point << '\n';
            }
            std::size_t milliseconds = 1000;
            if (const char *value = std::getenv("DRYC_FAULT_PAUSE_MS"); value && *value) {
                try { milliseconds = static_cast<std::size_t>(std::stoull(value)); }
                catch (const std::exception &) { milliseconds = 1000; }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(milliseconds));
            return;
        }
        throw std::runtime_error("dryc injected transaction fault at " + std::string(point));
    }
}
void commit_intelligence_manifest(const std::filesystem::path &root, const IntelligenceManifest &manifest) {
    if (!safe_generation_name(manifest.transaction_id) ||
        !safe_generation_name(manifest.graph_generation) ||
        (!manifest.retrieval_generation.empty() && !safe_generation_name(manifest.retrieval_generation)) ||
        (!manifest.canonical_generation.empty() && !safe_generation_name(manifest.canonical_generation)) ||
        (!manifest.evidence_generation.empty() && !safe_generation_name(manifest.evidence_generation)) ||
        (!manifest.parent_transaction_id.empty() && !safe_generation_name(manifest.parent_transaction_id))) {
        throw std::runtime_error("invalid project-intelligence transaction identity");
    }

    IntelligenceWriteLock writer_lock(root);
    const auto current = load_current_intelligence_manifest(root);
    const std::string current_id = current ? current->transaction_id : std::string{};
    if (current_id != manifest.parent_transaction_id) {
        throw std::runtime_error(
            "project-intelligence parent changed during scan; concurrent writer committed first");
    }

    // Durability barrier: immutable generations become durable before any manifest
    // can make them reachable, then the manifest becomes durable before the atomic
    // current-pointer switch. This is the explicit platform durability ordering claim.
    if (!manifest.retrieval_generation.empty())
        sync_generation(retrieval_generation_directory(root) / manifest.retrieval_generation);
    if (!manifest.canonical_generation.empty())
        sync_generation(canonical_generation_directory(root) / manifest.canonical_generation);
    sync_generation(graph_generation_directory(root) / manifest.graph_generation);
    if (!manifest.evidence_generation.empty())
        sync_generation(transaction_evidence_directory(root) / manifest.evidence_generation);

    const auto directory = intelligence_directory(root);
    std::error_code ec;
    std::filesystem::create_directories(directory, ec);
    if (ec) throw std::runtime_error("cannot create project-intelligence transaction directory");
    const std::string filename = manifest.transaction_id + ".txn";
    const auto path = directory / filename;
    auto temporary = path;
    temporary += ".tmp";
    const std::string body = manifest_body(manifest);
    {
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        if (!out) throw std::runtime_error("cannot write project-intelligence manifest");
        out << kManifestMagicV2 << '\n' << std::quoted(manifest_checksum(body)) << '\n' << body;
        if (!out) throw std::runtime_error("cannot finalize project-intelligence manifest");
    }
    sync_file(temporary);
    atomic_replace(temporary, path);
    sync_directory(directory);
    transaction_fault_point("after-manifest-generation");
    transaction_fault_point("before-current-switch");

    const auto pointer = current_pointer_path(root);
    auto temporary_pointer = pointer;
    temporary_pointer += ".tmp";
    {
        std::ofstream out(temporary_pointer, std::ios::trunc);
        if (!out) throw std::runtime_error("cannot write project-intelligence current pointer");
        out << filename << '\n';
        if (!out) throw std::runtime_error("cannot finalize project-intelligence current pointer");
    }
    sync_file(temporary_pointer);
    atomic_replace(temporary_pointer, pointer);
    sync_directory(directory);
    transaction_fault_point("after-current-switch");
}
} // namespace dryc
