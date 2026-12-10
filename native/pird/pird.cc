// pird: PIR worker.
//   pird --db db.bin --header header.json --socket path
//   pird --gen-header --rows R --cols C --out header.json
// Logs to stderr: start, load statistics and frame counts only.

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "absl/strings/numbers.h"
#include "pird/pird_lib.h"

namespace {

std::atomic<bool> g_stop{false};

void OnSignal(int) { g_stop.store(true); }

int Usage() {
  std::fprintf(stderr,
               "usage: pird --db <db.bin> --header <header.json> --socket "
               "<path>\n"
               "       pird --gen-header --rows R --cols C --out <header.json>\n");
  return 2;
}

}  // namespace

int main(int argc, char** argv) {
  std::string db, header, socket_path, out;
  int64_t rows = 0, cols = 0;
  bool gen = false;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    auto next = [&](std::string* v) {
      if (i + 1 >= argc) return false;
      *v = argv[++i];
      return true;
    };
    std::string v;
    if (a == "--gen-header") {
      gen = true;
    } else if (a == "--db") {
      if (!next(&db)) return Usage();
    } else if (a == "--header") {
      if (!next(&header)) return Usage();
    } else if (a == "--socket") {
      if (!next(&socket_path)) return Usage();
    } else if (a == "--out") {
      if (!next(&out)) return Usage();
    } else if (a == "--rows") {
      if (!next(&v) || !absl::SimpleAtoi(v, &rows)) return Usage();
    } else if (a == "--cols") {
      if (!next(&v) || !absl::SimpleAtoi(v, &cols)) return Usage();
    } else {
      return Usage();
    }
  }

  if (gen) {
    if (out.empty() || rows <= 0 || cols <= 0) return Usage();
    auto s = bf::pird::GenHeader(rows, cols, out);
    if (!s.ok()) {
      std::fprintf(stderr, "pird: gen-header failed: %s\n",
                   s.ToString().c_str());
      return 1;
    }
    std::fprintf(stderr, "pird: wrote %s (rows=%lld cols=%lld)\n", out.c_str(),
                 static_cast<long long>(rows), static_cast<long long>(cols));
    return 0;
  }
  if (db.empty() || header.empty() || socket_path.empty()) return Usage();

  std::fprintf(stderr, "pird: starting, loading database\n");
  auto pird = bf::pird::Pird::Load(db, header);
  if (!pird.ok()) {
    std::fprintf(stderr, "pird: load failed: %s\n",
                 pird.status().ToString().c_str());
    return 1;
  }
  std::fprintf(stderr,
               "pird: loaded rows=%lld cols=%lld db_version=%llu load=%.1fs "
               "preprocess=%.1fs request_len=%zu response_len=%zu\n",
               static_cast<long long>((*pird)->rows()),
               static_cast<long long>((*pird)->cols()),
               static_cast<unsigned long long>((*pird)->db_version()),
               (*pird)->load_seconds(), (*pird)->preprocess_seconds(),
               (*pird)->request_len(), (*pird)->response_len());

  struct sigaction sa;
  std::memset(&sa, 0, sizeof sa);
  sa.sa_handler = OnSignal;
  sigaction(SIGINT, &sa, nullptr);
  sigaction(SIGTERM, &sa, nullptr);
  std::signal(SIGPIPE, SIG_IGN);

  bf::pird::SocketOptions opt;
  opt.path = socket_path;
  auto server = bf::pird::SocketServer::Create(pird->get(), opt);
  if (!server.ok()) {
    std::fprintf(stderr, "pird: cannot listen: %s\n",
                 server.status().ToString().c_str());
    return 1;
  }
  std::fprintf(stderr, "pird: ready\n");
  (*server)->Run(g_stop);
  std::fprintf(stderr, "pird: stopping\n");
  return 0;  // ~SocketServer removes the socket file
}
