// Config "rewrite" / "format-icons"-style regex rules applied to window titles and app ids:
// util::rewriteString() and util::RegexCollection compile every rule key as a std::regex and
// apply it (regex_match/regex_replace with the rule's replacement) to the title. Input: a JSON
// object of {regex: replacement} rules, a NUL byte, then the title.
#include <cstdint>
#include <cstring>
#include <exception>
#include <string>

#include "common.hpp"
#include "util/json.hpp"
#include "util/regex_collection.hpp"
#include "util/rewrite_string.hpp"

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  fuzz::quiet();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const char* p = reinterpret_cast<const char*>(data);
  const void* nul = memchr(p, 0, size);
  if (nul == nullptr) return -1;
  const size_t n = static_cast<const char*>(nul) - p;
  const std::string rulesText(p, n);
  std::string title(p + n + 1, size - n - 1);
  Json::Value rules;
  try {
    rules = waybar::util::JsonParser().parse(rulesText);
  } catch (const std::runtime_error&) {
    return -1;  // the config loader rejects a config that is not JSON
  }
  (void)waybar::util::rewriteString(title, rules);
  if (!rules.isObject()) return 0;
  try {
    waybar::util::RegexCollection plain(rules, "default");
    std::string t1 = title;
    (void)plain.get(t1);
    waybar::util::RegexCollection esc(rules, "{}", waybar::util::default_priority_function, true);
    std::string t2 = title;
    bool matched = false;
    (void)esc.get(t2, matched);
  } catch (const std::regex_error&) {
    // RegexCollection's constructor lets an invalid rule regex escape; modules build it at
    // startup from the config, where an invalid regex is a config error.
  }
  return 0;
}
