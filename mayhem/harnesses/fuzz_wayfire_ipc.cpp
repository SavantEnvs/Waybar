// wayfire IPC (WAYFIRE_SOCKET): the u32-length-prefixed JSON frames wayfire sends to Waybar. The
// harness listens on a fake socket at $WAYFIRE_SOCKET; the real wayfire::IPC
// (IPC::get_instance(), as the wayfire modules use it) connects once per request (init_state: the
// five window-rules/* queries, plus the re-queries a new output triggers) and once for
// window-rules/events/watch, whose event stream its thread reads. Every read goes through Waybar's
// own read_exact / u32 length prefix / JSON parse (IPC::receive) and every event through
// root_event_handler / update_state_handler (State::update_view, Wset::locate_ws geometry maths).
//
// Input: a sequence of raw frames <u32 little-endian length><payload>, served byte for byte.
// Frames 0-4 answer list-outputs, list-wsets, list-views, get-focused-view and get-focused-output
// (and any re-query of the same method), frame 5 answers events/watch, the rest is the event
// stream. A final short frame is served truncated. A handler reads the state the way the wayfire
// workspaces/window modules do.
//
// Per input: a fresh IPC (get_instance() makes one when no module holds the last one), so no state
// is kept between inputs. The event thread logs "event stream closed" (spdlog warn) right after it
// lets go of the IPC; a log sink installed once in LLVMFuzzerInitialize signals that, and the
// input ends there. The thread then sleeps 2 s and exits on its own, touching nothing shared.
#include <signal.h>
#include <spdlog/sinks/base_sink.h>
#include <spdlog/spdlog.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "common.hpp"
#include "modules/wayfire/backend.hpp"

using waybar::modules::wayfire::EventHandler;
using waybar::modules::wayfire::IPC;

namespace {
// The client resizes a string to every declared frame length (read_exact); wayfire is trusted not
// to declare gigabytes, so inputs that would only measure the allocator are skipped (as sway's).
const uint32_t kMaxFrame = 1u << 16;
const char* const kMethods[] = {"window-rules/list-outputs", "window-rules/list-wsets",
                                "window-rules/list-views", "window-rules/get-focused-view",
                                "window-rules/get-focused-output"};

std::string g_sock;
int g_server = -1;
// Never destroyed: a sleeping event thread from an earlier input may still log at exit.
std::mutex& g_m = *new std::mutex;
std::condition_variable& g_cv = *new std::condition_variable;
uint64_t g_closed = 0;  // "event stream closed" messages seen
bool g_ready = false;   // handlers registered: the watch reply may go out
bool g_stop = false;
std::vector<std::string> g_frames;

struct CloseSink : spdlog::sinks::base_sink<std::mutex> {
 protected:
  void sink_it_(const spdlog::details::log_msg& msg) override {
    const std::string_view p(msg.payload.data(), msg.payload.size());
    if (p.find("Wayfire IPC: event stream closed") != std::string_view::npos) {
      std::lock_guard<std::mutex> l(g_m);
      ++g_closed;
      g_cv.notify_all();
    }
  }
  void flush_() override {}
};

bool readAll(int c, void* p, size_t n) {
  auto* b = static_cast<char*>(p);
  while (n > 0) {
    const ssize_t r = read(c, b, n);
    if (r <= 0) return false;
    b += r;
    n -= (size_t)r;
  }
  return true;
}

void writeAll(int c, const std::string& s) {
  size_t off = 0;
  while (off < s.size()) {
    const ssize_t w = send(c, s.data() + off, s.size() - off, MSG_NOSIGNAL);
    if (w <= 0) return;
    off += (size_t)w;
  }
}

// One client connection: read the request frame Waybar wrote, answer as wayfire would.
void handle(int c) {
  uint32_t len = 0;
  std::string req;
  if (readAll(c, &len, 4) && len <= kMaxFrame) {
    req.resize(len);
    if (!readAll(c, req.data(), len)) req.clear();
  }
  Json::Value json;
  Json::Reader().parse(req, json);
  const std::string method = json.isObject() ? json["method"].asString() : "";
  if (method == "window-rules/events/watch") {
    {
      std::unique_lock<std::mutex> l(g_m);
      g_cv.wait(l, [] { return g_ready; });
    }
    for (size_t i = 5; i < g_frames.size(); ++i) writeAll(c, g_frames[i]);
  } else {
    for (size_t i = 0; i < 5; ++i) {
      if (method == kMethods[i] && i < g_frames.size()) writeAll(c, g_frames[i]);
    }
  }
  shutdown(c, SHUT_WR);
  close(c);
}

void serve(std::vector<std::thread>* workers) {
  for (;;) {
    const int c = accept(g_server, nullptr, nullptr);
    if (c < 0) continue;
    {
      std::lock_guard<std::mutex> l(g_m);
      if (g_stop) {
        close(c);
        return;
      }
    }
    workers->emplace_back(handle, c);
  }
}

void wakeServer() {
  const int c = socket(AF_UNIX, SOCK_STREAM, 0);
  sockaddr_un a{};
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, g_sock.c_str(), sizeof(a.sun_path) - 1);
  if (connect(c, (sockaddr*)&a, sizeof a) != 0) abort();
  close(c);
}

// Reads the state the way the wayfire workspaces/window modules do.
EventHandler& g_reader = *new EventHandler([](const std::string&) {
  auto ipc = IPC::get_instance();
  auto lock = ipc->lock_state();
  const auto& views = ipc->get_views();
  for (const auto& [name, out] : ipc->get_outputs()) {
    (void)name.size();
    (void)(out.w + out.h + out.id);
    auto it = ipc->get_wsets().find(out.wset_idx);
    if (it == ipc->get_wsets().end()) continue;
    const auto& wset = it->second;
    const auto idx = wset.ws_idx();
    for (size_t i = 0; i < wset.wss.size(); ++i) {
      (void)(wset.wss[i].num_views + wset.wss[i].num_sticky_views + (i == idx));
    }
    auto v = views.find(wset.focused_view_id);
    if (v != views.end()) {
      (void)v->second["title"].asString();
      (void)v->second["app-id"].asString();
    }
  }
  (void)ipc->get_focused_output_name().size();
});
}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  signal(SIGPIPE, SIG_IGN);
  auto logger = std::make_shared<spdlog::logger>("fuzz", std::make_shared<CloseSink>());
  logger->set_level(spdlog::level::warn);
  spdlog::set_default_logger(logger);  // set once, not changed per input
  g_sock = fuzz::scratchDir() + "/wayfire.sock";
  setenv("WAYFIRE_SOCKET", g_sock.c_str(), 1);
  g_server = socket(AF_UNIX, SOCK_STREAM, 0);
  sockaddr_un a{};
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, g_sock.c_str(), sizeof(a.sun_path) - 1);
  unlink(a.sun_path);
  if (bind(g_server, (sockaddr*)&a, sizeof a) != 0 || listen(g_server, 16) != 0) abort();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  std::vector<std::string> frames;
  for (size_t off = 0; off < size;) {
    uint32_t len = 0;
    const size_t hdr = std::min<size_t>(4, size - off);
    memcpy(&len, data + off, hdr);
    if (hdr == 4 && len > kMaxFrame) return -1;
    const size_t n = std::min<size_t>(hdr + (size_t)len, size - off);
    frames.emplace_back(reinterpret_cast<const char*>(data + off), n);
    off += n;
  }
  uint64_t closed;
  {
    std::lock_guard<std::mutex> l(g_m);
    g_frames = std::move(frames);
    g_ready = false;
    g_stop = false;
    closed = g_closed;
  }
  std::vector<std::thread> workers;
  std::thread server(serve, &workers);

  std::shared_ptr<IPC> ipc;
  try {
    ipc = IPC::get_instance();  // init_state(), then starts the event thread
  } catch (const std::exception&) {
  }
  if (ipc) {
    for (const char* ev : {"view-mapped", "view-unmapped", "view-wset-changed", "view-focused",
                           "view-title-changed", "view-app-id-changed", "view-sticky",
                           "view-workspace-changed", "output-wset-changed",
                           "wset-workspace-changed", "output-gain-focus",
                           "plugin-activation-state-changed"}) {
      ipc->register_handler(ev, g_reader);
    }
  }
  std::unique_lock<std::mutex> l(g_m);
  g_ready = true;
  g_cv.notify_all();
  // The event thread's last touch of the IPC comes before its "event stream closed" warning.
  if (ipc) g_cv.wait(l, [&] { return g_closed != closed; });
  g_stop = true;
  l.unlock();
  if (ipc) ipc->unregister_handler(g_reader);
  ipc.reset();
  wakeServer();
  server.join();
  for (auto& w : workers) w.join();
  return 0;
}
