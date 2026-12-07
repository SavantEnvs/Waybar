// Waybar's config file: Config::load() parses the JSONC file (jsoncpp, comments allowed),
// resolves "include" entries (depth-limited, wildcard/relative path expansion) and merges them;
// getOutputConfigs() then matches the bar configs against an output by name/description/size.
#include <fcntl.h>
#include <unistd.h>

#include <cstdint>
#include <exception>
#include <string>

#include "common.hpp"
#include "config.hpp"

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  fuzz::quiet();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string path = fuzz::scratchDir() + "/config.jsonc";
  int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) abort();
  if (size && write(fd, data, size) != (ssize_t)size) abort();
  close(fd);
  try {
    waybar::Config conf;
    conf.load(path);
    (void)conf.getOutputConfigs("DP-1", "Fake DisplayPort output #1", 1920, 1080);
    (void)conf.getOutputConfigs("HDMI-A-1", "Dell Inc. DELL U2415", 0, 0);
  } catch (const std::exception&) {
    // load() throws on unparsable JSON and on bad includes: rejected config, not a bug.
  }
  return 0;
}
