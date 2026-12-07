// niri IPC event stream (NIRI_SOCKET): the line-delimited JSON events niri streams to Waybar. The
// harness listens on a fake socket at $NIRI_SOCKET and answers the "EventStream" handshake the way
// niri does; the real niri::IPC class (public constructor, as the niri modules create it) connects
// and its reader thread parses every line (IPC::startIPC / parseIPC: workspace/window/keyboard
// state updates, sorting, id lookups). The fuzz input is served as event lines on that stream.
// Handlers read the resulting state the way the niri workspaces/window/language modules do.
//
// IPC's reader thread is detached and keeps `this`, and reconnects after a 2 s back-off when the
// stream closes, so one IPC and one connection live for the whole process. Each input starts by
// resetting all of IPC's state (workspaces, windows, keyboard layouts and current index) and ends
// with a sentinel event the harness waits for, so each input's result depends only on that input.
// An input that itself carries a FuzzSentinel event is rejected: it would end the input early.
//
// giomm is initialised once (Gio::init()), as Waybar's Gtk::Application does in a real bar;
// without it every Gio stream wrapper niri::IPC makes fails glibmm's qdata registration. At exit
// the reader thread is left blocked in read_line on the still-open connection: it touches nothing
// while the process exits. (IPC::running_ is private, and deleting the IPC would free the `this`
// the detached thread holds, so the harness cannot stop the thread itself.)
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

#include <giomm/init.h>
#include <json/json.h>

#include "common.hpp"
#include "modules/niri/backend.hpp"

using waybar::modules::niri::EventHandler;
using waybar::modules::niri::IPC;

namespace {
int g_conn = -1;
IPC* g_ipc = nullptr;
// Never destroyed: the reader thread may still touch them at exit.
std::mutex& g_m = *new std::mutex;
std::condition_variable& g_cv = *new std::condition_variable;
uint64_t g_seen = 0;

const char kReset[] = "{\"WorkspacesChanged\":{\"workspaces\":[]}}\n{\"WindowsChanged\":{\"windows\":[]}}\n"
                      "{\"KeyboardLayoutsChanged\":{\"keyboard_layouts\":{\"names\":[],\"current_idx\":0}}}\n";

struct StateReader : EventHandler {
  void onEvent(const Json::Value&) override {
    auto lock = g_ipc->lockData();
    for (const auto& ws : g_ipc->workspaces()) {
      (void)ws["is_active"].asBool();
      (void)ws["output"].asString();
      (void)ws["name"].asString();
      (void)ws["idx"].asUInt();
      (void)ws["id"].asUInt64();
      (void)ws["active_window_id"].asUInt64();
    }
    for (const auto& win : g_ipc->windows()) {
      (void)win["id"].asUInt64();
      (void)win["workspace_id"].asUInt64();
      (void)win["title"].asString();
      (void)win["app_id"].asString();
      (void)win["layout"]["pos_in_scrolling_layout"][0].asInt64();
    }
    const auto& names = g_ipc->keyboardLayoutNames();
    const auto cur = g_ipc->keyboardLayoutCurrent();
    if (cur < names.size()) (void)names[cur].size();
  }
};

struct Sentinel : EventHandler {
  void onEvent(const Json::Value& ev) override {
    std::lock_guard<std::mutex> l(g_m);
    g_seen = ev["FuzzSentinel"].asUInt64();
    g_cv.notify_all();
  }
};

StateReader& g_reader = *new StateReader;
Sentinel& g_sentinel = *new Sentinel;
uint64_t g_iter = 0;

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
  Gio::init();
  fuzz::quiet();
  signal(SIGPIPE, SIG_IGN);
  const std::string sock = fuzz::scratchDir() + "/niri.sock";
  setenv("NIRI_SOCKET", sock.c_str(), 1);
  const int server = socket(AF_UNIX, SOCK_STREAM, 0);
  sockaddr_un a{};
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, sock.c_str(), sizeof(a.sun_path) - 1);
  unlink(a.sun_path);
  if (bind(server, (sockaddr*)&a, sizeof a) != 0 || listen(server, 4) != 0) abort();
  g_ipc = new IPC();  // connects (queued in the backlog) and starts the reader thread
  g_conn = accept(server, nullptr, nullptr);
  if (g_conn < 0) abort();
  // Handshake: read the "EventStream" request line, answer as niri does.
  std::string req;
  char c;
  while (read(g_conn, &c, 1) == 1 && c != '\n') req += c;
  if (req != "\"EventStream\"") abort();
  const char ok[] = "{\"Ok\":\"Handled\"}\n";
  writeAll(ok, sizeof ok - 1);
  for (const char* ev : {"WorkspacesChanged", "WorkspaceActivated", "WorkspaceActiveWindowChanged",
                         "WorkspaceUrgencyChanged", "KeyboardLayoutsChanged",
                         "KeyboardLayoutSwitched", "WindowsChanged", "WindowOpenedOrChanged",
                         "WindowClosed", "WindowFocusChanged", "WindowLayoutsChanged"}) {
    g_ipc->registerForIPC(ev, &g_reader);
  }
  g_ipc->registerForIPC("FuzzSentinel", &g_sentinel);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Reject inputs with a line the reader would dispatch as the harness's own sentinel.
  {
    const std::string in(reinterpret_cast<const char*>(data), size);
    Json::CharReaderBuilder b;
    const std::unique_ptr<Json::CharReader> r(b.newCharReader());
    for (size_t pos = 0; pos <= in.size();) {
      size_t nl = in.find('\n', pos);
      if (nl == std::string::npos) nl = in.size();
      Json::Value v;
      if (nl > pos &&
          r->parse(in.data() + pos, in.data() + nl, &v, nullptr) && v.isObject() &&
          v.isMember("FuzzSentinel")) {
        return -1;
      }
      pos = nl + 1;
    }
  }
  const uint64_t iter = ++g_iter;
  writeAll(kReset, sizeof kReset - 1);
  writeAll(reinterpret_cast<const char*>(data), size);
  const std::string end = "\n{\"FuzzSentinel\":" + std::to_string(iter) + "}\n";
  writeAll(end.data(), end.size());
  std::unique_lock<std::mutex> l(g_m);
  g_cv.wait(l, [&] { return g_seen == iter; });
  return 0;
}
