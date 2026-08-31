#include "dryc/platform.hpp"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#include <io.h>
#include <cstdio>
#else
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <unistd.h>
#ifdef __linux__
#include <fstream>
#include <string>
#endif
#endif

namespace dryc {

bool stdin_is_terminal() {
#ifdef _WIN32
    return ::_isatty(::_fileno(stdin)) != 0;
#else
    return ::isatty(STDIN_FILENO) != 0;
#endif
}

bool stdout_is_terminal() {
#ifdef _WIN32
    return ::_isatty(::_fileno(stdout)) != 0;
#else
    return ::isatty(STDOUT_FILENO) != 0;
#endif
}

std::size_t console_width(std::size_t fallback) {
#ifdef _WIN32
    CONSOLE_SCREEN_BUFFER_INFO info{};
    const HANDLE handle = ::GetStdHandle(STD_OUTPUT_HANDLE);
    if (handle != INVALID_HANDLE_VALUE && handle != nullptr &&
        ::GetConsoleScreenBufferInfo(handle, &info) != 0) {
        const auto width = static_cast<long>(info.srWindow.Right) -
                           static_cast<long>(info.srWindow.Left) + 1L;
        if (width > 0) return static_cast<std::size_t>(width);
    }
#else
    winsize size{};
    if (::ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col != 0)
        return static_cast<std::size_t>(size.ws_col);
#endif
    return fallback;
}

void prepare_console_output() {
#ifdef _WIN32
    if (!stdout_is_terminal()) return;
    (void)::SetConsoleOutputCP(CP_UTF8);
    (void)::SetConsoleCP(CP_UTF8);
    const HANDLE handle = ::GetStdHandle(STD_OUTPUT_HANDLE);
    if (handle == INVALID_HANDLE_VALUE || handle == nullptr) return;
    DWORD mode = 0;
    if (::GetConsoleMode(handle, &mode) == 0) return;
    (void)::SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
#endif
}

std::size_t process_peak_rss_bytes() {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS counters{};
    counters.cb = sizeof(counters);
    if (::GetProcessMemoryInfo(::GetCurrentProcess(), &counters, sizeof(counters)) != 0) {
        return static_cast<std::size_t>(counters.PeakWorkingSetSize);
    }
    return 0;
#elif defined(__linux__)
    // getrusage(RUSAGE_SELF).ru_maxrss can inherit a larger pre-exec high-water
    // mark on Linux. /proc/self/status is process-local and reports VmHWM in KiB.
    std::ifstream status("/proc/self/status");
    std::string key;
    while (status >> key) {
        if (key == "VmHWM:") {
            std::size_t kib = 0;
            std::string unit;
            if (status >> kib >> unit) return kib * 1024U;
            return 0;
        }
        std::string rest;
        std::getline(status, rest);
    }
    return 0;
#elif defined(__APPLE__)
    rusage usage{};
    if (::getrusage(RUSAGE_SELF, &usage) == 0) {
        return static_cast<std::size_t>(usage.ru_maxrss);
    }
    return 0;
#else
    rusage usage{};
    if (::getrusage(RUSAGE_SELF, &usage) == 0) {
        return static_cast<std::size_t>(usage.ru_maxrss) * 1024U;
    }
    return 0;
#endif
}

const char *platform_runtime_name() {
#ifdef _WIN32
    return "windows";
#elif defined(__APPLE__)
    return "macos";
#elif defined(__linux__)
    return "linux";
#else
    return "posix";
#endif
}

} // namespace dryc
