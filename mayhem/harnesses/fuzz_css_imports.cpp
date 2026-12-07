// The user stylesheet: CssReloadHelper::parseImports() follows @import rules (regex scan,
// recursive walk with a visited set) to find every file to watch, and transform_8bit_to_hex()
// rewrites #RRGGBBAA colors in the style file before GTK loads it. Input: NUL-separated CSS
// files; the first is style.css, the i-th is reachable as "f<i>.css".
#include <fcntl.h>
#include <unistd.h>

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "common.hpp"
#include "util/css_reload_helper.hpp"
#include "util/hex_checker.hpp"

namespace {
// The real helper reads files and resolves paths through these two virtuals; serve them from the
// input so a run never touches files outside the input (upstream's own test does the same).
class FuzzCssHelper : public waybar::CssReloadHelper {
 public:
  explicit FuzzCssHelper(std::map<std::string, std::string> files)
      : CssReloadHelper("style.css", [](const std::string&) {}), files_(std::move(files)) {}
  std::vector<std::string> run() { return parseImports("style.css"); }

 protected:
  std::string getFileContents(const std::string& filename) override {
    auto it = files_.find(filename);
    return it == files_.end() ? std::string() : it->second;
  }
  std::string findPath(const std::string& filename) override {
    return files_.count(filename) ? filename : std::string();
  }

 private:
  std::map<std::string, std::string> files_;
};
}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  fuzz::quiet();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string in(reinterpret_cast<const char*>(data), size);
  std::map<std::string, std::string> files;
  size_t start = 0;
  for (int i = 0; start <= in.size() && i < 8; i++) {
    size_t end = in.find('\0', start);
    if (end == std::string::npos) end = in.size();
    files[i == 0 ? std::string("style.css") : "f" + std::to_string(i) + ".css"] =
        in.substr(start, end - start);
    start = end + 1;
  }
  FuzzCssHelper helper(files);
  (void)helper.run();

  const std::string path = fuzz::scratchDir() + "/style.css";
  int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) abort();
  const std::string& main = files["style.css"];
  if (!main.empty() && write(fd, main.data(), main.size()) != (ssize_t)main.size()) abort();
  close(fd);
  (void)transform_8bit_to_hex(path);
  return 0;
}
