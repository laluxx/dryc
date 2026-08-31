#pragma once

#include <cstddef>

namespace dryc {

[[nodiscard]] bool stdin_is_terminal();
[[nodiscard]] bool stdout_is_terminal();
[[nodiscard]] std::size_t console_width(std::size_t fallback = 100);
void prepare_console_output();
[[nodiscard]] const char *platform_runtime_name();
[[nodiscard]] std::size_t process_peak_rss_bytes();

} // namespace dryc
