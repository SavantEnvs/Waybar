// Text a custom module's script prints (return-type "json"): Waybar parses each line with
// util::JsonParser (rewriting "\x" escapes, then jsoncpp), then turns the text/tooltip/alt
// strings into Pango markup with sanitize_string, measures/truncates them with the UTF-8 helpers
// (max-length) and flattens/splits them with the util/string.hpp helpers.
#include <cstdint>
#include <exception>
#include <string>

#include "common.hpp"
#include "util/json.hpp"
#include "util/sanitize_str.hpp"
#include "util/string.hpp"
#include "util/utf8_string.hpp"

namespace {
void textHelpers(const std::string& s, size_t maxLen) {
  std::string clean = waybar::util::sanitize_string(s);
  (void)waybar::util::utf8_width(clean);
  std::string trunc = s;
  waybar::util::utf8_truncate(trunc, "…", maxLen);
  (void)toSingleLine(s);
  (void)trim(s);
  (void)capitalize(s);
  (void)rfindOutsideParens(s, ':');
  (void)split(s, ",", -1);
}
}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  fuzz::quiet();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  const size_t maxLen = data[0] % 64;
  const std::string line(reinterpret_cast<const char*>(data) + 1, size - 1);
  textHelpers(line, maxLen);
  waybar::util::JsonParser parser;
  Json::Value v;
  try {
    v = parser.parse(line);
  } catch (const std::runtime_error&) {
    return 0;  // not JSON: Waybar falls back to treating the line as plain text (done above).
  }
  if (!v.isObject()) return 0;
  for (const char* key : {"text", "alt", "tooltip", "class", "percentage"}) {
    const Json::Value& f = v[key];
    if (f.isString()) textHelpers(f.asString(), maxLen);
    if (f.isArray())
      for (const auto& e : f)
        if (e.isString()) textHelpers(e.asString(), maxLen);
  }
  return 0;
}
