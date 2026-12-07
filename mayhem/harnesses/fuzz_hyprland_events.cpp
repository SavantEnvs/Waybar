// Hyprland event socket (.socket2.sock): the bytes the compositor streams to Waybar. The harness
// serves the fuzz input on a fake socket at the path Hyprland uses
// ($XDG_RUNTIME_DIR/hypr/$HYPRLAND_INSTANCE_SIGNATURE/.socket2.sock); the real IPC class connects,
// reads, splits the stream into lines and dispatches each event to the registered handlers
// (IPC::readEvents / parseIPC). The handlers parse the payloads the way the workspace modules do,
// through Waybar's workspace_identity API.
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <string>

#include "common.hpp"
#include "modules/hyprland/backend.hpp"
#include "modules/hyprland/workspace_identity.hpp"

using namespace waybar::modules::hyprland;

namespace {
int g_server = -1;
const char kSentinel[] = "\nfuzzend>>done\n";

// IPC's constructor is protected (IPC::inst() is the singleton); upstream's tests subclass it too.
struct TestIPC : IPC {
  TestIPC() : IPC() {}
};

struct WorkspaceHandler : EventHandler {
  void onEvent(const std::string& ev) override {
    const auto sep = ev.find(">>");
    if (sep == std::string::npos) return;
    const std::string payload = ev.substr(sep + 2);
    // Payloads are comma-separated fields; workspace names/ids among them.
    size_t start = 0;
    while (start <= payload.size()) {
      size_t end = payload.find(',', start);
      if (end == std::string::npos) end = payload.size();
      const std::string field = payload.substr(start, end - start);
      WorkspaceSelector sel(field);
      (void)sel.rawName();
      (void)workspaceKindForAddress(field);
      (void)workspaceDisplayName(field, sel.kind);
      start = end + 1;
    }
  }
};

struct SentinelHandler : EventHandler {
  std::mutex m;
  std::condition_variable cv;
  bool done = false;
  void onEvent(const std::string&) override {
    std::lock_guard<std::mutex> l(m);
    done = true;
    cv.notify_all();
  }
};
}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  fuzz::quiet();
  signal(SIGPIPE, SIG_IGN);
  const std::string dir = fuzz::scratchDir();
  std::filesystem::create_directories(dir + "/hypr/fuzz");
  setenv("XDG_RUNTIME_DIR", dir.c_str(), 1);
  setenv("HYPRLAND_INSTANCE_SIGNATURE", "fuzz", 1);
  g_server = socket(AF_UNIX, SOCK_STREAM, 0);
  sockaddr_un a{};
  a.sun_family = AF_UNIX;
  const std::string sock = dir + "/hypr/fuzz/.socket2.sock";
  strncpy(a.sun_path, sock.c_str(), sizeof(a.sun_path) - 1);
  unlink(a.sun_path);
  if (bind(g_server, (sockaddr*)&a, sizeof a) != 0 || listen(g_server, 4) != 0) abort();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  WorkspaceHandler ws;
  SentinelHandler end;
  {
    TestIPC ipc;
    for (const char* ev : {"workspace", "workspacev2", "createworkspace", "createworkspacev2",
                           "destroyworkspace", "destroyworkspacev2", "focusedmon", "moveworkspace",
                           "moveworkspacev2", "renameworkspace", "activespecial", "openwindow",
                           "closewindow", "movewindow", "movewindowv2", "activewindow",
                           "activewindowv2", "windowtitle", "windowtitlev2", "submap",
                           "activelayout", "urgent", "fullscreen"}) {
      ipc.registerForIPC(ev, &ws);
    }
    ipc.registerForIPC("fuzzend", &end);
    const int c = accept(g_server, nullptr, nullptr);
    if (c < 0) abort();
    size_t off = 0;
    while (off < size) {
      const ssize_t w = write(c, data + off, size - off);
      if (w <= 0) break;
      off += (size_t)w;
    }
    (void)!write(c, kSentinel, sizeof kSentinel - 1);
    {
      // The sentinel is always a complete line after the input, so the reader reaches it.
      std::unique_lock<std::mutex> l(end.m);
      end.cv.wait(l, [&] { return end.done; });
    }
    ipc.unregisterForIPC(&ws);
    ipc.unregisterForIPC(&end);
    close(c);
  }
  return 0;
}
