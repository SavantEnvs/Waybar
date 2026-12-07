// mango IPC (socket at $MANGO_INSTANCE_SIGNATURE): the "watch all-monitors" stream of JSON monitor
// snapshots mango sends to Waybar. The harness listens on a fake socket at that path; the real
// mango::IPC singleton (IPC::getInstance(), as the mango modules use it) connects, subscribes, and
// its reader thread splits the stream into lines and parses each (IPC::startIPC / parseIPC:
// monitor map, active client, keyboard layout, keymode). The fuzz input is served as lines on that
// stream. Handlers read the resulting state through the public getters, as the mango
// workspaces/window/layout modules do.
//
// The reader reconnects after a 2 s back-off when the stream closes, and IPC is a singleton with a
// private constructor, so one IPC and one connection live for the whole process; each input ends
// with a sentinel snapshot the harness waits for.
//
// State kept between inputs, and why each input still depends only on itself: IPC never erases a
// monitor (handleMonitorUpdate only does monitors_[name] = mon), so monitor names are limited to a
// fixed set, kNames (inputs naming any other monitor are rejected), and every input starts with a
// reset snapshot that overwrites each of those names with a bare {"name":...} and makes the last
// one active with no client, an empty keyboard layout and an empty keymode. That covers every
// field parseIPC writes (monitors_, active_client_, focusing_client_id_, keyboard_layout_,
// keymode_), so the state at the start of each input is always the same. Inputs that carry the
// harness's own fuzz_seq/fuzz_reset keys are rejected too, since they would end an input early.
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>

#include <json/json.h>

#include "common.hpp"
#include "modules/mango/backend.hpp"

using waybar::modules::mango::EventHandler;
using waybar::modules::mango::IPC;

namespace {
int g_conn = -1;
// Never destroyed: the reader thread may still touch them at exit.
std::mutex& g_m = *new std::mutex;
std::condition_variable& g_cv = *new std::condition_variable;
uint64_t g_seen = 0;
uint64_t g_iter = 0;
// The monitor names an input may use: the seeds' output, a second one, and a nameless monitor.
const char* const kNames[] = {"HEADLESS-1", "HEADLESS-2", "DP-1", "HDMI-A-1", ""};
std::string g_reset;  // built once from kNames

struct Reader : EventHandler {
  void onEvent(const Json::Value& root) override {
    if (root.isMember("fuzz_reset")) return;
    // Sentinel snapshot: {"monitors":[],"fuzz_seq":N}
    if (root["fuzz_seq"].isUInt64()) {
      std::lock_guard<std::mutex> l(g_m);
      g_seen = root["fuzz_seq"].asUInt64();
      g_cv.notify_all();
      return;
    }
    auto& ipc = IPC::getInstance();
    for (const auto& [name, mon] : ipc.getMonitors()) {
      const Json::Value m = ipc.getMonitor(name);
      const auto& tags = m["tags"];
      if (m["active_tags"].isArray() && m["active_tags"].size() == 1) {
        (void)m["active_tags"][0].asInt();
      }
      (void)m["active"].asBool();
      for (const auto& tag : tags) {
        (void)tag["index"].asInt();
        (void)tag["client_count"].asInt();
        (void)tag["is_active"].asBool();
      }
      const Json::Value client = ipc.getActiveClientForMonitor(name);
      if (client.isObject()) {
        (void)client["title"].asString();
        (void)client["appid"].asString();
        (void)client["tags"][0].asInt();
        (void)client["monitor"].asString();
      }
      (void)ipc.getLayoutSymbolForMonitor(name);
    }
    (void)ipc.getKeyboardLayout();
    (void)ipc.getKeymode();
  }
};
Reader& g_reader = *new Reader;

void writeAll(const char* p, size_t n) {
  while (n > 0) {
    const ssize_t w = send(g_conn, p, n, MSG_NOSIGNAL);
    if (w <= 0) abort();
    p += w;
    n -= (size_t)w;
  }
}
}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  fuzz::quiet();
  signal(SIGPIPE, SIG_IGN);
  const std::string sock = fuzz::scratchDir() + "/mango.sock";
  setenv("MANGO_INSTANCE_SIGNATURE", sock.c_str(), 1);
  const int server = socket(AF_UNIX, SOCK_STREAM, 0);
  sockaddr_un a{};
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, sock.c_str(), sizeof(a.sun_path) - 1);
  unlink(a.sun_path);
  if (bind(server, (sockaddr*)&a, sizeof a) != 0 || listen(server, 4) != 0) abort();
  IPC& ipc = IPC::getInstance();  // connects (queued in the backlog) and starts the reader
  g_conn = accept(server, nullptr, nullptr);
  if (g_conn < 0) abort();
  // The subscription line, as mango reads it.
  std::string req;
  char c;
  while (read(g_conn, &c, 1) == 1 && c != '\n') req += c;
  if (req != "watch all-monitors") abort();
  ipc.registerForIPC("monitor", &g_reader);
  // The active (last) monitor resets the client, keyboard layout and keymode.
  g_reset = "{\"fuzz_reset\":true,\"monitors\":[";
  for (const char* n : kNames) {
    g_reset += std::string("{\"name\":\"") + n + "\"" +
               (*n ? "}," : ",\"active\":true,\"active_client\":null,\"keyboardlayout\":\"\",\"keymode\":\"\"}");
  }
  g_reset += "]}\n";
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Scan the lines as IPC::startIPC/parseIPC will, and reject inputs outside the bounded state.
  {
    const std::string in(reinterpret_cast<const char*>(data), size);
    Json::CharReaderBuilder b;
    const std::unique_ptr<Json::CharReader> r(b.newCharReader());
    for (size_t pos = 0; pos <= in.size();) {
      size_t nl = in.find('\n', pos);
      if (nl == std::string::npos) nl = in.size();
      Json::Value root;
      if (nl > pos && r->parse(in.data() + pos, in.data() + nl, &root, nullptr) && root.isObject()) {
        if (root.isMember("fuzz_seq") || root.isMember("fuzz_reset")) return -1;
        if (root.isMember("monitors") && root["monitors"].isArray()) {
          try {
            for (const auto& mon : root["monitors"]) {
              const std::string name = mon["name"].asString();
              bool known = false;
              for (const char* n : kNames) known = known || name == n;
              if (!known) return -1;
            }
          } catch (const std::exception&) {
            // parseIPC throws at the same monitor and stops there.
          }
        }
      }
      pos = nl + 1;
    }
  }
  const uint64_t iter = ++g_iter;
  writeAll(g_reset.data(), g_reset.size());
  writeAll(reinterpret_cast<const char*>(data), size);
  const std::string end = "\n{\"monitors\":[],\"fuzz_seq\":" + std::to_string(iter) + "}\n";
  writeAll(end.data(), end.size());
  std::unique_lock<std::mutex> l(g_m);
  g_cv.wait(l, [&] { return g_seen == iter; });
  return 0;
}
