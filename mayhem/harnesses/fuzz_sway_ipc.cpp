// sway/i3 IPC (SWAYSOCK): the binary i3-ipc frames ("i3-ipc" magic, u32 payload size, u32 type,
// payload) the compositor sends to Waybar. The harness listens on a fake socket at $SWAYSOCK; the
// real sway::Ipc class connects twice (command + event sockets) exactly as against sway. The fuzz
// input is served as the stream on both connections: sendCmd() reads command replies from it and
// subscribe() reads event frames until the subscribe reply (Ipc::send/recv framing, signal
// dispatch). The connected handlers parse each payload with Waybar's JsonParser, as the sway
// modules do.
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <string>

#include "common.hpp"
#include "modules/sway/ipc/client.hpp"
#include "modules/sway/ipc/ipc.hpp"
#include "util/json.hpp"

using waybar::modules::sway::Ipc;

namespace {
int g_server = -1;
const size_t kHeader = 14;  // "i3-ipc" + u32 size + u32 type
const uint32_t kMaxPayload = 1u << 16;

void walk(const Json::Value& v, int depth) {
  if (depth > 32) return;
  if (v.isObject()) {
    if (v["name"].isString()) (void)v["name"].asString().size();
    if (v["num"].isInt()) (void)v["num"].asInt();
    if (v["focused"].isBool()) (void)v["focused"].asBool();
    for (const auto& k : {"nodes", "floating_nodes", "focus"}) {
      if (v[k].isArray()) walk(v[k], depth + 1);
    }
  } else if (v.isArray()) {
    for (const auto& e : v) walk(e, depth + 1);
  }
}

void onPayload(const Ipc::ipc_response& res) {
  waybar::util::JsonParser parser;
  try {
    walk(parser.parse(res.payload), 0);
  } catch (const std::exception&) {
  }
}

// Every frame the client reads ends up as one allocation of the declared payload size. sway is
// trusted not to declare gigabytes, so skip inputs that would only measure the allocator.
bool sane(const uint8_t* data, size_t size) {
  size_t off = 0;
  while (off + kHeader <= size) {
    if (memcmp(data + off, "i3-ipc", 6) != 0) return true;
    uint32_t len;
    memcpy(&len, data + off + 6, 4);
    if (len > kMaxPayload) return false;
    off += kHeader + len;
  }
  return true;
}

int acceptOne() { return accept(g_server, nullptr, nullptr); }

void serve(int c, const uint8_t* data, size_t size) {
  size_t off = 0;
  while (off < size) {
    const ssize_t w = send(c, data + off, size - off, MSG_NOSIGNAL);
    if (w <= 0) break;
    off += (size_t)w;
  }
  shutdown(c, SHUT_WR);
}

void drain() {
  for (int c; (c = acceptOne()) >= 0;) close(c);
}
}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  fuzz::quiet();
  signal(SIGPIPE, SIG_IGN);
  const std::string sock = fuzz::scratchDir() + "/sway.sock";
  setenv("SWAYSOCK", sock.c_str(), 1);
  g_server = socket(AF_UNIX, SOCK_STREAM, 0);
  sockaddr_un a{};
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, sock.c_str(), sizeof(a.sun_path) - 1);
  unlink(a.sun_path);
  if (bind(g_server, (sockaddr*)&a, sizeof a) != 0 || listen(g_server, 16) != 0) abort();
  // connect() on a unix socket completes once queued, so accepts never need to block.
  fcntl(g_server, F_SETFL, O_NONBLOCK);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > (1u << 20) || !sane(data, size)) return 0;
  try {
    Ipc ipc;
    const int cmd = acceptOne();
    const int ev = acceptOne();
    if (cmd < 0 || ev < 0) abort();
    ipc.signal_cmd.connect(sigc::ptr_fun(onPayload));
    ipc.signal_event.connect(sigc::ptr_fun(onPayload));
    serve(cmd, data, size);
    serve(ev, data, size);
    // Command replies: read frames until the stream ends (sendCmd reconnects on failure).
    for (int i = 0; i < 64; i++) {
      try {
        ipc.sendCmd(IPC_GET_WORKSPACES);
      } catch (const std::exception&) {
        break;
      }
    }
    // Event stream up to the subscribe reply.
    try {
      ipc.subscribe(R"(["workspace","mode","window","barconfig_update","input"])");
    } catch (const std::exception&) {
    }
    drain();
    close(cmd);
    close(ev);
  } catch (const std::exception&) {
    drain();
  }
  return 0;
}
