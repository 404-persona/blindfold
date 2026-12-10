#include "pird/pird_lib.h"

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <exception>
#include <fstream>
#include <mutex>
#include <sstream>
#include <thread>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/escaping.h"
#include "absl/strings/str_cat.h"
#include "hintless_simplepir/serialization.pb.h"
#include "nlohmann/json.hpp"
#include "openssl/sha.h"
#include "params/params.h"
#include "wire/wire.h"

namespace bf::pird {

namespace {

using hintless_pir::HintlessPirServerPublicParams;
using hintless_pir::hintless_simplepir::Parameters;
using hintless_pir::hintless_simplepir::Server;
using Clock = std::chrono::steady_clock;

constexpr int64_t kMaxDim = int64_t{1} << 24;
constexpr int64_t kMaxRecords = int64_t{1} << 32;

double Seconds(Clock::time_point from) {
  return std::chrono::duration<double>(Clock::now() - from).count();
}

void Log(const std::string& msg) { std::fprintf(stderr, "pird: %s\n", msg.c_str()); }

absl::Status ValidateShape(int64_t rows, int64_t cols) {
  if (rows <= 0 || cols <= 0 || rows > kMaxDim || cols > kMaxDim ||
      rows * cols > kMaxRecords) {
    return absl::InvalidArgumentError("rows/cols out of range");
  }
  return absl::OkStatus();
}

std::string HexLower(const uint8_t* d, size_t n) {
  static const char* kHex = "0123456789abcdef";
  std::string out;
  out.reserve(n * 2);
  for (size_t i = 0; i < n; ++i) {
    out.push_back(kHex[d[i] >> 4]);
    out.push_back(kHex[d[i] & 15]);
  }
  return out;
}

absl::StatusOr<std::string> ReadTextFile(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return absl::NotFoundError(absl::StrCat("cannot open ", path));
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

absl::Status GetInt(const nlohmann::json& j, const char* key, bool required,
                    int64_t* out, bool* present) {
  auto it = j.find(key);
  *present = it != j.end();
  if (!*present) {
    return required ? absl::InvalidArgumentError(
                          absl::StrCat("header: missing ", key))
                    : absl::OkStatus();
  }
  if (!it->is_number_integer() ||
      (it->is_number_unsigned() &&
       it->get<uint64_t>() > uint64_t{INT64_MAX}) ||
      it->get<int64_t>() < 0) {
    return absl::InvalidArgumentError(
        absl::StrCat("header: ", key, " is not a non-negative integer"));
  }
  *out = it->get<int64_t>();
  return absl::OkStatus();
}

}  // namespace

uint32_t WireStatus(const absl::Status& status) {
  switch (status.code()) {
    case absl::StatusCode::kOk:
      return kStatusOk;
    case absl::StatusCode::kOutOfRange:
      return kStatusWrongLength;
    case absl::StatusCode::kInvalidArgument:
      return kStatusParseError;
    default:
      return kStatusInternal;
  }
}

absl::Status GenHeader(int64_t rows, int64_t cols,
                       const std::string& out_path) {
  try {
    if (auto s = ValidateShape(rows, cols); !s.ok()) return s;
    Parameters params = MakeParams(rows, cols);
    // Fresh seeds exactly as the library samples them: a server over an empty
    // (all zero) database of this shape, preprocessed once.
    auto server = Server::Create(params);
    if (!server.ok()) return server.status();
    if (auto s = (*server)->Preprocess(); !s.ok()) return s;
    std::string pp = (*server)->GetPublicParams().SerializeAsString();
    nlohmann::json j;
    j["rows"] = rows;
    j["cols"] = cols;
    j["db_version"] = 0;
    j["public_params_b64"] = absl::Base64Escape(pp);
    j["request_len"] = wire::RequestLen(params);
    j["response_len"] = wire::ResponseLen(params);
    std::string tmp = out_path + ".tmp";
    {
      std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
      if (!out) return absl::UnavailableError("cannot write " + tmp);
      out << j.dump(2) << "\n";
      out.flush();
      if (!out) return absl::UnavailableError("write failed: " + tmp);
    }
    if (std::rename(tmp.c_str(), out_path.c_str()) != 0) {
      return absl::UnavailableError("cannot rename to " + out_path);
    }
    return absl::OkStatus();
  } catch (const std::exception& e) {
    return absl::InternalError(e.what());
  }
}

absl::StatusOr<std::unique_ptr<Pird>> Pird::Load(const std::string& db_path,
                                                 const std::string& header_path) {
  try {
    auto t0 = Clock::now();
    auto text = ReadTextFile(header_path);
    if (!text.ok()) return text.status();
    nlohmann::json j = nlohmann::json::parse(*text, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
      return absl::InvalidArgumentError("header is not a JSON object");
    }
    std::unique_ptr<Pird> p(new Pird());
    int64_t db_version = 0, req_len = 0, resp_len = 0;
    bool present = false, has_req = false, has_resp = false;
    if (auto s = GetInt(j, "rows", true, &p->rows_, &present); !s.ok()) return s;
    if (auto s = GetInt(j, "cols", true, &p->cols_, &present); !s.ok()) return s;
    if (auto s = GetInt(j, "db_version", true, &db_version, &present); !s.ok())
      return s;
    if (auto s = GetInt(j, "request_len", true, &req_len, &has_req); !s.ok())
      return s;
    if (auto s = GetInt(j, "response_len", true, &resp_len, &has_resp);
        !s.ok())
      return s;
    p->db_version_ = static_cast<uint64_t>(db_version);
    if (auto s = ValidateShape(p->rows_, p->cols_); !s.ok()) return s;
    auto b64 = j.find("public_params_b64");
    if (b64 == j.end() || !b64->is_string()) {
      return absl::InvalidArgumentError("header: missing public_params_b64");
    }
    p->public_params_b64_ = b64->get<std::string>();
    std::string pp;
    if (!absl::Base64Unescape(p->public_params_b64_, &pp)) {
      return absl::InvalidArgumentError("header: public_params_b64 not base64");
    }
    HintlessPirServerPublicParams seeds;
    if (!seeds.ParseFromString(pp)) {
      return absl::InvalidArgumentError("header: public params do not parse");
    }

    p->params_ = MakeParams(p->rows_, p->cols_);
    p->request_len_ = wire::RequestLen(p->params_);
    p->response_len_ = wire::ResponseLen(p->params_);
    if (p->request_len_ == 0 || p->response_len_ == 0) {
      return absl::InvalidArgumentError("no valid wire lengths for this shape");
    }
    if (has_req && static_cast<uint64_t>(req_len) != p->request_len_) {
      return absl::FailedPreconditionError(
          absl::StrCat("header request_len ", req_len, " != wire ",
                       p->request_len_));
    }
    if (has_resp && static_cast<uint64_t>(resp_len) != p->response_len_) {
      return absl::FailedPreconditionError(
          absl::StrCat("header response_len ", resp_len, " != wire ",
                       p->response_len_));
    }

    // Database file: exactly rows*cols bytes.
    const uint64_t want = static_cast<uint64_t>(p->rows_) * p->cols_;
    struct stat st;
    if (stat(db_path.c_str(), &st) != 0) {
      return absl::NotFoundError(absl::StrCat("cannot stat ", db_path));
    }
    if (!S_ISREG(st.st_mode) || static_cast<uint64_t>(st.st_size) != want) {
      return absl::FailedPreconditionError(
          absl::StrCat("db size ", st.st_size, " != rows*cols ", want));
    }

    // Optional db_sha256: when present it must be 64 hex characters and match
    // the database file, or pird refuses to start.
    bool check_sha = false;
    std::string want_sha;
    if (auto it = j.find("db_sha256"); it != j.end()) {
      if (!it->is_string()) {
        return absl::InvalidArgumentError("header: db_sha256 is not a string");
      }
      want_sha = it->get<std::string>();
      if (want_sha.size() != 64 ||
          !std::all_of(want_sha.begin(), want_sha.end(),
                       [](unsigned char c) { return std::isxdigit(c) != 0; })) {
        return absl::InvalidArgumentError("header: db_sha256 is not 64 hex");
      }
      std::transform(want_sha.begin(), want_sha.end(), want_sha.begin(),
                     [](unsigned char c) { return std::tolower(c); });
      check_sha = true;
    }
    SHA256_CTX sha;
    SHA256_Init(&sha);

    auto server = Server::Create(p->params_);
    if (!server.ok()) return server.status();
    p->server_ = std::move(*server);

    std::ifstream in(db_path, std::ios::binary);
    if (!in) return absl::NotFoundError(absl::StrCat("cannot open ", db_path));
    std::vector<char> buf(1 << 20);
    uint64_t done = 0;
    auto* db = p->server_->GetDatabase();
    while (done < want) {
      size_t n = static_cast<size_t>(
          std::min<uint64_t>(buf.size(), want - done));
      in.read(buf.data(), n);
      if (static_cast<size_t>(in.gcount()) != n) {
        return absl::DataLossError("short read of db file");
      }
      SHA256_Update(&sha, buf.data(), n);
      for (size_t i = 0; i < n; ++i) {
        if (auto s = db->Append(absl::string_view(&buf[i], 1)); !s.ok()) {
          return s;
        }
      }
      done += n;
    }
    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256_Final(digest, &sha);
    if (check_sha && HexLower(digest, sizeof digest) != want_sha) {
      return absl::FailedPreconditionError(
          "header db_sha256 does not match the database file");
    }
    p->load_seconds_ = Seconds(t0);

    auto t1 = Clock::now();
    if (auto s = p->server_->PreprocessWithSeeds(seeds); !s.ok()) return s;
    p->preprocess_seconds_ = Seconds(t1);
    return p;
  } catch (const std::exception& e) {
    return absl::InternalError(absl::StrCat("load failed: ", e.what()));
  }
}

absl::StatusOr<std::string> Pird::Answer(absl::string_view frame) const {
  try {
    if (frame.size() != request_len_) {
      return absl::OutOfRangeError("wrong frame length");
    }
    auto decoded = wire::DecodeRequest(frame, params_);
    if (!decoded.ok()) {
      return absl::InvalidArgumentError("request does not parse");
    }
    if (decoded->second != db_version_) {
      return absl::InvalidArgumentError("db_version mismatch");
    }
    auto resp = server_->HandleRequest(decoded->first);
    if (!resp.ok()) {
      // Structurally valid frames the library still rejects are bad input.
      return absl::InvalidArgumentError("request rejected");
    }
    auto out = wire::EncodeResponse(*resp, params_);
    if (!out.ok()) return absl::InternalError("response encoding failed");
    if (out->size() != response_len_) {
      return absl::InternalError("response length mismatch");
    }
    return out;
  } catch (...) {
    return absl::InternalError("unexpected exception");
  }
}

// --- Socket server -----------------------------------------------------------

namespace {

void PutU32(uint8_t* p, uint32_t v) {
  p[0] = v;
  p[1] = v >> 8;
  p[2] = v >> 16;
  p[3] = v >> 24;
}
uint32_t GetU32(const uint8_t* p) {
  return p[0] | (p[1] << 8) | (p[2] << 16) | (uint32_t(p[3]) << 24);
}

// Reads exactly n bytes; false on EOF, error or idle timeout.
bool ReadFull(int fd, void* buf, size_t n, int timeout_ms,
              const std::atomic<bool>& stop) {
  char* c = static_cast<char*>(buf);
  size_t got = 0;
  int waited = 0;
  while (got < n) {
    pollfd pfd{fd, POLLIN, 0};
    int r = poll(&pfd, 1, 200);
    if (stop.load()) return false;
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) {
      waited += 200;
      if (waited >= timeout_ms) return false;
      continue;
    }
    ssize_t k = recv(fd, c + got, n - got, 0);
    if (k <= 0) {
      if (k < 0 && (errno == EINTR || errno == EAGAIN)) continue;
      return false;
    }
    got += k;
    waited = 0;
  }
  return true;
}

bool WriteFull(int fd, const void* buf, size_t n) {
  const char* c = static_cast<const char*>(buf);
  while (n > 0) {
    ssize_t k = send(fd, c, n, MSG_NOSIGNAL);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) return false;
    c += k;
    n -= k;
  }
  return true;
}

bool SendReply(int fd, uint32_t status, const std::string& payload) {
  uint8_t hdr[8];
  PutU32(hdr, status);
  PutU32(hdr + 4, static_cast<uint32_t>(payload.size()));
  return WriteFull(fd, hdr, 8) &&
         (payload.empty() || WriteFull(fd, payload.data(), payload.size()));
}

}  // namespace

struct SocketServer::Impl {
  const Pird* pird = nullptr;
  SocketOptions options;
  int listen_fd = -1;
  std::string path;

  std::mutex mu;
  // Separate condition variables: one predicate each, so a notify can never
  // be consumed by a waiter of the other predicate.
  std::condition_variable slot_cv;  // active_frames < max_concurrent_frames
  std::condition_variable conn_cv;  // connections == 0
  int active_frames = 0;
  int connections = 0;
  std::atomic<uint64_t> frames{0};

  void AcquireFrameSlot() {
    std::unique_lock<std::mutex> l(mu);
    slot_cv.wait(l,
                 [&] { return active_frames < options.max_concurrent_frames; });
    ++active_frames;
  }
  void ReleaseFrameSlot() {
    std::lock_guard<std::mutex> l(mu);
    --active_frames;
    slot_cv.notify_one();
  }

  void Serve(int fd, const std::atomic<bool>& stop) {
    std::string frame;
    for (;;) {
      uint8_t hdr[4];
      if (!ReadFull(fd, hdr, 4, options.idle_timeout_ms, stop)) break;
      uint32_t len = GetU32(hdr);
      if (len > pird->request_len()) {
        // Never read or allocate for an over-long frame; close afterwards.
        SendReply(fd, kStatusWrongLength, "");
        break;
      }
      frame.resize(len);
      if (len > 0 && !ReadFull(fd, frame.data(), len, options.idle_timeout_ms,
                               stop)) {
        break;
      }
      AcquireFrameSlot();
      absl::StatusOr<std::string> resp = pird->Answer(frame);
      ReleaseFrameSlot();
      frames.fetch_add(1, std::memory_order_relaxed);
      bool sent = resp.ok() ? SendReply(fd, kStatusOk, *resp)
                            : SendReply(fd, WireStatus(resp.status()), "");
      if (!sent) break;
    }
    close(fd);
    // Notify while holding the lock: Run cannot observe 0 and destroy this
    // object before the notify has finished touching the condition variable.
    std::lock_guard<std::mutex> l(mu);
    --connections;
    conn_cv.notify_all();
  }
};

SocketServer::SocketServer(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}

SocketServer::~SocketServer() {
  if (impl_ && impl_->listen_fd >= 0) {
    close(impl_->listen_fd);
    unlink(impl_->path.c_str());
  }
}

absl::StatusOr<std::unique_ptr<SocketServer>> SocketServer::Create(
    const Pird* pird, const SocketOptions& options) {
  if (pird == nullptr || options.path.empty() ||
      options.max_concurrent_frames < 1 || options.max_connections < 1) {
    return absl::InvalidArgumentError("bad socket options");
  }
  sockaddr_un addr{};
  if (options.path.size() >= sizeof(addr.sun_path)) {
    return absl::InvalidArgumentError("socket path too long");
  }
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, options.path.c_str(), options.path.size() + 1);

  // Replace a stale socket, but never anything that is not a socket.
  struct stat st;
  if (lstat(options.path.c_str(), &st) == 0) {
    if (!S_ISSOCK(st.st_mode)) {
      return absl::AlreadyExistsError("socket path exists and is not a socket");
    }
    unlink(options.path.c_str());
  }
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return absl::InternalError("socket() failed");
  mode_t old = umask(0177);
  int rc = bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
  umask(old);
  if (rc != 0) {
    int e = errno;
    close(fd);
    return absl::UnavailableError(
        absl::StrCat("bind failed: ", std::strerror(e)));
  }
  chmod(options.path.c_str(), 0600);
  if (listen(fd, 64) != 0) {
    close(fd);
    unlink(options.path.c_str());
    return absl::UnavailableError("listen failed");
  }
  auto impl = std::make_unique<Impl>();
  impl->pird = pird;
  impl->options = options;
  impl->listen_fd = fd;
  impl->path = options.path;
  return std::unique_ptr<SocketServer>(new SocketServer(std::move(impl)));
}

void SocketServer::Run(const std::atomic<bool>& stop) {
  Impl& im = *impl_;
  auto last_log = Clock::now();
  uint64_t last_frames = 0;
  while (!stop.load()) {
    pollfd pfd{im.listen_fd, POLLIN, 0};
    int r = poll(&pfd, 1, 200);
    if (Clock::now() - last_log >= std::chrono::minutes(1)) {
      uint64_t f = im.frames.load();
      Log(absl::StrCat("frames_last_minute=", f - last_frames));
      last_frames = f;
      last_log = Clock::now();
    }
    if (r <= 0) continue;
    int fd = accept4(im.listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
    if (fd < 0) continue;
    bool admit;
    {
      std::lock_guard<std::mutex> l(im.mu);
      admit = im.connections < im.options.max_connections;
      if (admit) ++im.connections;
    }
    if (!admit) {
      close(fd);
      continue;
    }
    try {
      std::thread([&im, fd, &stop] { im.Serve(fd, stop); }).detach();
    } catch (...) {
      close(fd);
      std::lock_guard<std::mutex> l(im.mu);
      --im.connections;
    }
  }
  // Connection threads notice `stop` within one poll tick.
  std::unique_lock<std::mutex> l(im.mu);
  im.conn_cv.wait(l, [&] { return im.connections == 0; });
}

}  // namespace bf::pird
