// Hyprland request socket (.socket.sock): the JSON replies Waybar reads back from `j/workspaces`
// and friends. A fake Hyprland serves the fuzz input as the reply; the real
// IPC::getSocket1JsonReply() reads it (getSocket1Reply) and parses it (JsonParser, with its \x
// escape rewrite), and each returned workspace object goes through parseWorkspaceIdentity(), as
// the workspaces module does on (re)load.
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <mutex>
#include <condition_variable>
#include <string>
#include <thread>

#include "common.hpp"
#include "modules/hyprland/backend.hpp"
#include "modules/hyprland/workspace_identity.hpp"

using namespace waybar::modules::hyprland;

namespace {
struct TestIPC : IPC {
  TestIPC() : IPC() {}
};

int g_server = -1;
// Heap-allocated and never destroyed: the server thread waits on the condition variable for the
// whole process lifetime, and glibc's pthread_cond_destroy (a static destructor at exit) blocks
// while a waiter remains, which hung the process on exit.
std::mutex& g_m = *new std::mutex;
std::condition_variable& g_cv = *new std::condition_variable;
std::string g_reply;
bool g_have = false;

// One request per input: wait for the reply to serve, accept, drain the request, answer, close.
void serve() {
  for (;;) {
    std::string reply;
    {
      std::unique_lock<std::mutex> l(g_m);
      g_cv.wait(l, [] { return g_have; });
      reply = g_reply;
      g_have = false;
    }
    const int c = accept(g_server, nullptr, nullptr);
    if (c < 0) continue;
    char buf[4096];
    (void)!read(c, buf, sizeof buf);
    size_t off = 0;
    while (off < reply.size()) {
      const ssize_t w = write(c, reply.data() + off, reply.size() - off);
      if (w <= 0) break;
      off += (size_t)w;
    }
    close(c);
  }
}

TestIPC* g_ipc = nullptr;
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
  const std::string sock = dir + "/hypr/fuzz/.socket.sock";
  strncpy(a.sun_path, sock.c_str(), sizeof(a.sun_path) - 1);
  unlink(a.sun_path);
  if (bind(g_server, (sockaddr*)&a, sizeof a) != 0 || listen(g_server, 4) != 0) abort();
  std::thread(serve).detach();
  // No .socket2.sock exists, so the IPC's event listener fails to connect and stops; the object
  // is only used for its (stateless) JSON reply path.
  g_ipc = new TestIPC();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  {
    std::lock_guard<std::mutex> l(g_m);
    g_reply.assign(reinterpret_cast<const char*>(data), size);
    g_have = true;
  }
  g_cv.notify_all();
  Json::Value reply;
  try {
    reply = g_ipc->getSocket1JsonReply("workspaces");
  } catch (const std::runtime_error&) {
    return 0;  // JsonParser rejects invalid JSON with runtime_error; the module logs and skips it.
  }
  {
    if (reply.isArray()) {
      for (const auto& ws : reply) {
        auto id = parseWorkspaceIdentity(ws);
        if (!id) continue;
        (void)id->number();
        (void)id->asSelector().rawName();
        if (ws.isObject() && ws["name"].isString()) (void)id->matches(ws["name"].asString());
        WorkspaceIdentity copy = *id;
        if (ws.isObject() && ws["id"].isConvertibleTo(Json::stringValue))
          copy.renumber(ws["id"].asString());
        (void)workspaceLessById(*id, copy);
        (void)workspaceLessByDefault(*id, copy);
      }
    } else if (reply.isObject()) {
      (void)parseWorkspaceIdentity(reply);
    }
  }
  return 0;
}
