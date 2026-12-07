// Shared helpers for the Waybar fuzz harnesses.
#pragma once
#include <spdlog/spdlog.h>
#include <unistd.h>

#include <cstdlib>
#include <string>

namespace fuzz {
// A per-process scratch directory under $TMPDIR (default /tmp).
inline std::string scratchDir() {
  static std::string dir = [] {
    const char* t = getenv("TMPDIR");
    std::string tmpl = std::string(t && *t ? t : "/tmp") + "/waybar-fuzz-XXXXXX";
    char* d = mkdtemp(tmpl.data());
    if (d == nullptr) abort();
    return std::string(d);
  }();
  return dir;
}
// Waybar logs through spdlog; silence it once, before any input runs (not changed per input).
inline void quiet() { spdlog::set_level(spdlog::level::off); }
}  // namespace fuzz
