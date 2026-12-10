#include "pird/pird_lib.h"

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "absl/strings/escaping.h"
#include "capi/bf_pir_client.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "openssl/sha.h"
#include "nlohmann/json.hpp"
#include "params/params.h"
#include "wire/wire.h"

namespace {

using bf::pird::Pird;
using bf::pird::SocketOptions;
using bf::pird::SocketServer;

constexpr int64_t kRows = 128;
constexpr int64_t kCols = 64;

std::string TestDir() {
  const char* d = std::getenv("TEST_TMPDIR");
  return d ? d : ".";
}

std::string ReadFile(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

void WriteFile(const std::string& path, const std::string& data) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out.write(data.data(), data.size());
}

class PirdTest : public ::testing::Test {
 protected:
  static void SetUpTestSuite() {
    db_ = new std::string(kRows * kCols, '\0');
    std::mt19937_64 rng(1234);
    for (auto& c : *db_) c = static_cast<char>(rng());
    db_path_ = new std::string(TestDir() + "/db.bin");
    header_path_ = new std::string(TestDir() + "/header.json");
    WriteFile(*db_path_, *db_);
    ASSERT_TRUE(bf::pird::GenHeader(kRows, kCols, *header_path_).ok());
    // Add a version and a field a later builder would add.
    auto j = nlohmann::json::parse(ReadFile(*header_path_));
    j["db_version"] = 7;
    j["format"] = "future-field";
    WriteFile(*header_path_, j.dump());
    auto p = Pird::Load(*db_path_, *header_path_);
    ASSERT_TRUE(p.ok()) << p.status();
    pird_ = p->release();
    std::string pp;
    ASSERT_TRUE(absl::Base64Unescape(pird_->PublicParamsB64(), &pp));
    ASSERT_EQ(bf_client_new(kRows, kCols,
                            reinterpret_cast<const uint8_t*>(pp.data()),
                            pp.size(), &client_),
              0);
  }
  static void TearDownTestSuite() {
    bf_client_free(client_);
    delete pird_;
  }

  static std::string NewClientQuery(bf_client* c, int64_t column,
                                    uint64_t version) {
    std::string q(bf_client_request_len(c), '\0');
    EXPECT_EQ(bf_client_query(c, column, version,
                              reinterpret_cast<uint8_t*>(q.data()), q.size()),
              0);
    return q;
  }

  static void ExpectColumn(bf_client* c, const std::string& resp,
                           int64_t column) {
    ASSERT_EQ(resp.size(), bf_client_response_len(c));
    std::vector<uint8_t> col(kRows);
    ASSERT_EQ(bf_client_decode_column(
                  c, reinterpret_cast<const uint8_t*>(resp.data()),
                  resp.size(), col.data(), col.size()),
              0);
    for (int64_t r = 0; r < kRows; ++r) {
      ASSERT_EQ(col[r], static_cast<uint8_t>((*db_)[r * kCols + column]))
          << "column " << column << " row " << r;
    }
  }

  static std::string* db_;
  static std::string* db_path_;
  static std::string* header_path_;
  static Pird* pird_;
  static bf_client* client_;
};

std::string* PirdTest::db_ = nullptr;
std::string* PirdTest::db_path_ = nullptr;
std::string* PirdTest::header_path_ = nullptr;
Pird* PirdTest::pird_ = nullptr;
bf_client* PirdTest::client_ = nullptr;

TEST_F(PirdTest, LoadAndAnswerMatchesDatabase) {
  for (int64_t column : {int64_t{0}, int64_t{13}, kCols - 1}) {
    auto resp = pird_->Answer(NewClientQuery(client_, column, 7));
    ASSERT_TRUE(resp.ok()) << resp.status();
    ExpectColumn(client_, *resp, column);
  }
}

TEST_F(PirdTest, WrongLengthFrameIsError) {
  std::string good = NewClientQuery(client_, 5, 7);
  for (const std::string& bad :
       {std::string(), good.substr(0, good.size() - 1), good + "x"}) {
    auto resp = pird_->Answer(bad);
    ASSERT_FALSE(resp.ok());
    EXPECT_EQ(bf::pird::WireStatus(resp.status()), 1u);
  }
  auto resp = pird_->Answer(good);
  ASSERT_TRUE(resp.ok()) << resp.status();
  ExpectColumn(client_, *resp, 5);
}

TEST_F(PirdTest, PublicParamsFromHeaderAreUsed) {
  auto j = nlohmann::json::parse(ReadFile(*header_path_));
  EXPECT_EQ(pird_->PublicParamsB64(), j["public_params_b64"].get<std::string>());
  EXPECT_EQ(pird_->db_version(), 7u);
}

TEST_F(PirdTest, DbVersionMismatchIsError) {
  auto resp = pird_->Answer(NewClientQuery(client_, 5, 8));
  ASSERT_FALSE(resp.ok());
  EXPECT_EQ(bf::pird::WireStatus(resp.status()), 2u);
  // Garbage of the right length is a parse error, not a crash.
  std::string garbage(pird_->request_len(), '\xab');
  auto g = pird_->Answer(garbage);
  ASSERT_FALSE(g.ok());
  EXPECT_EQ(bf::pird::WireStatus(g.status()), 2u);
  // Still fine afterwards.
  auto ok = pird_->Answer(NewClientQuery(client_, 5, 7));
  ASSERT_TRUE(ok.ok()) << ok.status();
}

TEST_F(PirdTest, GenHeaderWritesLensAndParams) {
  std::string path = TestDir() + "/gen-header.json";
  ASSERT_TRUE(bf::pird::GenHeader(kRows, kCols, path).ok());
  auto j = nlohmann::json::parse(ReadFile(path));
  auto params = bf::MakeParams(kRows, kCols);
  EXPECT_EQ(j["rows"], kRows);
  EXPECT_EQ(j["cols"], kCols);
  EXPECT_EQ(j["db_version"], 0);
  EXPECT_EQ(j["request_len"].get<size_t>(), bf::wire::RequestLen(params));
  EXPECT_EQ(j["response_len"].get<size_t>(), bf::wire::ResponseLen(params));
  std::string pp;
  ASSERT_TRUE(absl::Base64Unescape(j["public_params_b64"].get<std::string>(),
                                   &pp));
  hintless_pir::HintlessPirServerPublicParams parsed;
  ASSERT_TRUE(parsed.ParseFromString(pp));
  EXPECT_FALSE(parsed.prng_seed_lwe_query_pad().empty());
  // Fresh seeds every time.
  std::string path2 = TestDir() + "/gen-header2.json";
  ASSERT_TRUE(bf::pird::GenHeader(kRows, kCols, path2).ok());
  EXPECT_NE(nlohmann::json::parse(ReadFile(path2))["public_params_b64"],
            j["public_params_b64"]);
  EXPECT_FALSE(bf::pird::GenHeader(0, kCols, path).ok());
}

TEST_F(PirdTest, LoadRefusesInconsistentFiles) {
  // Wrong db size.
  std::string short_db = TestDir() + "/short.bin";
  WriteFile(short_db, db_->substr(0, db_->size() - 1));
  EXPECT_FALSE(Pird::Load(short_db, *header_path_).ok());
  // Wrong request_len / response_len.
  auto j = nlohmann::json::parse(ReadFile(*header_path_));
  for (const char* key : {"request_len", "response_len"}) {
    auto k = j;
    k[key] = k[key].get<size_t>() + 1;
    std::string p = TestDir() + "/bad-header.json";
    WriteFile(p, k.dump());
    EXPECT_FALSE(Pird::Load(*db_path_, p).ok()) << key;
  }
  // Missing field, not JSON, missing files.
  auto k = j;
  k.erase("public_params_b64");
  WriteFile(TestDir() + "/bad-header.json", k.dump());
  EXPECT_FALSE(Pird::Load(*db_path_, TestDir() + "/bad-header.json").ok());
  WriteFile(TestDir() + "/bad-header.json", "not json");
  EXPECT_FALSE(Pird::Load(*db_path_, TestDir() + "/bad-header.json").ok());
  EXPECT_FALSE(Pird::Load(TestDir() + "/nope.bin", *header_path_).ok());
  EXPECT_FALSE(Pird::Load(*db_path_, TestDir() + "/nope.json").ok());
  // request_len / response_len are required.
  for (const char* key : {"request_len", "response_len"}) {
    auto m = j;
    m.erase(key);
    WriteFile(TestDir() + "/min-header.json", m.dump());
    EXPECT_FALSE(Pird::Load(*db_path_, TestDir() + "/min-header.json").ok())
        << key;
  }
}

std::string Sha256Hex(const std::string& data) {
  uint8_t d[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const uint8_t*>(data.data()), data.size(), d);
  static const char* kHex = "0123456789abcdef";
  std::string out;
  for (uint8_t b : d) {
    out.push_back(kHex[b >> 4]);
    out.push_back(kHex[b & 15]);
  }
  return out;
}

TEST_F(PirdTest, LoadVerifiesDbSha256WhenPresent) {
  auto j = nlohmann::json::parse(ReadFile(*header_path_));
  const std::string hp = TestDir() + "/sha-header.json";
  // Matching digest (any hex case): loads.
  j["db_sha256"] = Sha256Hex(*db_);
  WriteFile(hp, j.dump());
  EXPECT_TRUE(Pird::Load(*db_path_, hp).ok());
  // Wrong digest, same size db: refuses to start.
  std::string flipped = *db_;
  flipped[100] ^= 1;
  const std::string flipped_path = TestDir() + "/flipped.bin";
  WriteFile(flipped_path, flipped);
  auto bad = Pird::Load(flipped_path, hp);
  ASSERT_FALSE(bad.ok());
  EXPECT_THAT(std::string(bad.status().message()),
              ::testing::HasSubstr("db_sha256"));
  // A digest of the wrong shape or type is refused too.
  for (auto v : {nlohmann::json("zz"), nlohmann::json(5),
                 nlohmann::json(std::string(64, 'g'))}) {
    auto k = j;
    k["db_sha256"] = v;
    WriteFile(hp, k.dump());
    EXPECT_FALSE(Pird::Load(*db_path_, hp).ok()) << v;
  }
  // Absent digest (older headers): accepted.
  j.erase("db_sha256");
  WriteFile(hp, j.dump());
  EXPECT_TRUE(Pird::Load(*db_path_, hp).ok());
}

// --- Socket tests -----------------------------------------------------------

int Connect(const std::string& path) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::snprintf(addr.sun_path, sizeof addr.sun_path, "%s", path.c_str());
  EXPECT_EQ(connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr), 0);
  timeval tv{20, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  return fd;
}

bool WriteAll(int fd, const void* p, size_t n) {
  const char* c = static_cast<const char*>(p);
  while (n) {
    ssize_t w = send(fd, c, n, MSG_NOSIGNAL);
    if (w <= 0) return false;
    c += w;
    n -= w;
  }
  return true;
}

// Returns bytes read (n unless EOF/error).
size_t ReadAll(int fd, void* p, size_t n) {
  char* c = static_cast<char*>(p);
  size_t got = 0;
  while (got < n) {
    ssize_t r = recv(fd, c + got, n - got, 0);
    if (r <= 0) break;
    got += r;
  }
  return got;
}

bool SendFrame(int fd, const std::string& frame, uint32_t declared_len) {
  uint8_t hdr[4] = {uint8_t(declared_len), uint8_t(declared_len >> 8),
                    uint8_t(declared_len >> 16), uint8_t(declared_len >> 24)};
  return WriteAll(fd, hdr, 4) && WriteAll(fd, frame.data(), frame.size());
}

struct Reply {
  uint32_t status = 99;
  std::string payload;
  bool ok = false;
};

Reply ReadReply(int fd) {
  Reply r;
  uint8_t h[8];
  if (ReadAll(fd, h, 8) != 8) return r;
  r.status = h[0] | (h[1] << 8) | (h[2] << 16) | (uint32_t(h[3]) << 24);
  uint32_t len = h[4] | (h[5] << 8) | (h[6] << 16) | (uint32_t(h[7]) << 24);
  r.payload.resize(len);
  r.ok = ReadAll(fd, r.payload.data(), len) == len;
  return r;
}

class SocketTest : public PirdTest {
 protected:
  void SetUp() override {
    // TEST_TMPDIR can exceed the 107-byte sun_path limit: use a relative path.
    ASSERT_EQ(chdir(TestDir().c_str()), 0);
    path_ = "pird.sock";
    SocketOptions opt;
    opt.path = path_;
    opt.idle_timeout_ms = 5000;
    auto s = SocketServer::Create(pird_, opt);
    ASSERT_TRUE(s.ok()) << s.status();
    server_ = std::move(*s);
    stop_ = false;
    thread_ = std::thread([this] { server_->Run(stop_); });
  }
  void TearDown() override {
    stop_ = true;
    thread_.join();
    server_.reset();
    EXPECT_NE(access(path_.c_str(), F_OK), 0) << "socket not removed";
  }
  std::string path_;
  std::unique_ptr<SocketServer> server_;
  std::atomic<bool> stop_{false};
  std::thread thread_;
};

TEST_F(SocketTest, ModeIs0600AndMultipleFramesPerConnection) {
  struct stat st;
  ASSERT_EQ(stat(path_.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600u);
  int fd = Connect(path_);
  for (int64_t column : {int64_t{3}, int64_t{40}}) {
    std::string q = NewClientQuery(client_, column, 7);
    ASSERT_TRUE(SendFrame(fd, q, q.size()));
    Reply r = ReadReply(fd);
    ASSERT_TRUE(r.ok);
    ASSERT_EQ(r.status, 0u);
    ExpectColumn(client_, r.payload, column);
  }
  // A wrong-length (shorter) frame gets status 1 and the connection stays up.
  std::string q = NewClientQuery(client_, 9, 7);
  std::string shorter = q.substr(0, q.size() - 5);
  ASSERT_TRUE(SendFrame(fd, shorter, shorter.size()));
  Reply bad = ReadReply(fd);
  ASSERT_TRUE(bad.ok);
  EXPECT_EQ(bad.status, 1u);
  EXPECT_TRUE(bad.payload.empty());
  // Version mismatch is status 2.
  std::string v = NewClientQuery(client_, 9, 99);
  ASSERT_TRUE(SendFrame(fd, v, v.size()));
  Reply mism = ReadReply(fd);
  ASSERT_TRUE(mism.ok);
  EXPECT_EQ(mism.status, 2u);
  // And the next correct frame works.
  std::string good = NewClientQuery(client_, 9, 7);
  ASSERT_TRUE(SendFrame(fd, good, good.size()));
  Reply r = ReadReply(fd);
  ASSERT_TRUE(r.ok);
  ASSERT_EQ(r.status, 0u);
  ExpectColumn(client_, r.payload, 9);
  close(fd);
}

TEST_F(SocketTest, OverlongFrameIsRejectedAndConnectionClosed) {
  int fd = Connect(path_);
  // Declared length far beyond RequestLen: no body is sent or read.
  uint8_t hdr[4] = {0xff, 0xff, 0xff, 0x7f};
  ASSERT_TRUE(WriteAll(fd, hdr, 4));
  Reply r = ReadReply(fd);
  ASSERT_TRUE(r.ok);
  EXPECT_EQ(r.status, 1u);
  EXPECT_TRUE(r.payload.empty());
  char c;
  EXPECT_EQ(recv(fd, &c, 1, 0), 0) << "connection should be closed";
  close(fd);
  // Just one byte too long is also rejected immediately.
  fd = Connect(path_);
  uint32_t n = pird_->request_len() + 1;
  uint8_t h2[4] = {uint8_t(n), uint8_t(n >> 8), uint8_t(n >> 16),
                   uint8_t(n >> 24)};
  ASSERT_TRUE(WriteAll(fd, h2, 4));
  r = ReadReply(fd);
  ASSERT_TRUE(r.ok);
  EXPECT_EQ(r.status, 1u);
  close(fd);
  // The server is unaffected.
  fd = Connect(path_);
  std::string q = NewClientQuery(client_, 21, 7);
  ASSERT_TRUE(SendFrame(fd, q, q.size()));
  r = ReadReply(fd);
  ASSERT_TRUE(r.ok);
  ASSERT_EQ(r.status, 0u);
  ExpectColumn(client_, r.payload, 21);
  close(fd);
}

TEST_F(SocketTest, ConcurrentClientsGetTheirOwnAnswers) {
  std::string pp;
  ASSERT_TRUE(absl::Base64Unescape(pird_->PublicParamsB64(), &pp));
  constexpr int kThreads = 6;
  std::atomic<int> failures{0};
  std::vector<std::thread> ts;
  for (int t = 0; t < kThreads; ++t) {
    ts.emplace_back([&, t] {
      bf_client* c = nullptr;
      if (bf_client_new(kRows, kCols, reinterpret_cast<const uint8_t*>(pp.data()),
                        pp.size(), &c) != 0) {
        ++failures;
        return;
      }
      int fd = Connect(path_);
      for (int i = 0; i < 3; ++i) {
        int64_t column = (t * 7 + i * 11) % kCols;
        std::string q(bf_client_request_len(c), '\0');
        if (bf_client_query(c, column, 7, reinterpret_cast<uint8_t*>(q.data()),
                            q.size()) != 0 ||
            !SendFrame(fd, q, q.size())) {
          ++failures;
          break;
        }
        Reply r = ReadReply(fd);
        std::vector<uint8_t> col(kRows);
        if (!r.ok || r.status != 0 ||
            bf_client_decode_column(
                c, reinterpret_cast<const uint8_t*>(r.payload.data()),
                r.payload.size(), col.data(), col.size()) != 0) {
          ++failures;
          break;
        }
        for (int64_t row = 0; row < kRows; ++row) {
          if (col[row] != static_cast<uint8_t>((*db_)[row * kCols + column])) {
            ++failures;
            break;
          }
        }
      }
      close(fd);
      bf_client_free(c);
    });
  }
  for (auto& th : ts) th.join();
  EXPECT_EQ(failures.load(), 0);
}

// --- Shutdown and timeout tests ---------------------------------------------

using Clock = std::chrono::steady_clock;

class ShutdownTest : public PirdTest {
 protected:
  void Start(SocketOptions opt) {
    ASSERT_EQ(chdir(TestDir().c_str()), 0);
    opt.path = "pird-shutdown.sock";
    path_ = opt.path;
    auto s = SocketServer::Create(pird_, opt);
    ASSERT_TRUE(s.ok()) << s.status();
    server_ = std::move(*s);
    stop_ = false;
    thread_ = std::thread([this] { server_->Run(stop_); });
  }
  // Stops the server and returns how long Run took to return.
  double StopAndJoin() {
    auto t0 = Clock::now();
    stop_ = true;
    thread_.join();
    double s = std::chrono::duration<double>(Clock::now() - t0).count();
    server_.reset();
    EXPECT_NE(access(path_.c_str(), F_OK), 0) << "socket not removed";
    return s;
  }
  std::string path_;
  std::unique_ptr<SocketServer> server_;
  std::atomic<bool> stop_{false};
  std::thread thread_;
};

TEST_F(ShutdownTest, StopWithOpenIdleConnections) {
  SocketOptions opt;
  Start(opt);
  std::vector<int> fds;
  for (int i = 0; i < 5; ++i) fds.push_back(Connect(path_));
  // One of them is mid-frame (header only).
  uint32_t n = pird_->request_len();
  uint8_t h[4] = {uint8_t(n), uint8_t(n >> 8), uint8_t(n >> 16),
                  uint8_t(n >> 24)};
  ASSERT_TRUE(WriteAll(fds[0], h, 4));
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  EXPECT_LT(StopAndJoin(), 5.0);
  for (int fd : fds) close(fd);
}

TEST_F(ShutdownTest, StopWhileFramesWaitForASlot) {
  SocketOptions opt;
  opt.max_concurrent_frames = 1;
  Start(opt);
  std::string q = NewClientQuery(client_, 3, 7);
  std::vector<int> fds;
  for (int i = 0; i < 6; ++i) {
    fds.push_back(Connect(path_));
    ASSERT_TRUE(SendFrame(fds.back(), q, q.size()));
  }
  // Let the frames queue up behind the single slot, then stop mid-flight.
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  EXPECT_LT(StopAndJoin(), 30.0);
  for (int fd : fds) close(fd);
}

TEST_F(ShutdownTest, RepeatedStartStopWithBusyConnections) {
  std::string q = NewClientQuery(client_, 3, 7);
  for (int round = 0; round < 5; ++round) {
    SocketOptions opt;
    opt.max_concurrent_frames = 2;
    Start(opt);
    std::vector<int> fds;
    for (int i = 0; i < 4; ++i) {
      fds.push_back(Connect(path_));
      ASSERT_TRUE(SendFrame(fds.back(), q, q.size()));
    }
    EXPECT_LT(StopAndJoin(), 30.0);
    for (int fd : fds) close(fd);
  }
}

TEST_F(ShutdownTest, PartialFrameHitsIdleTimeout) {
  SocketOptions opt;
  opt.idle_timeout_ms = 600;
  Start(opt);
  int fd = Connect(path_);
  uint32_t n = pird_->request_len();
  uint8_t h[4] = {uint8_t(n), uint8_t(n >> 8), uint8_t(n >> 16),
                  uint8_t(n >> 24)};
  ASSERT_TRUE(WriteAll(fd, h, 4));
  std::string part(100, 'x');
  ASSERT_TRUE(WriteAll(fd, part.data(), part.size()));
  auto t0 = Clock::now();
  char c;
  EXPECT_EQ(recv(fd, &c, 1, 0), 0) << "server should drop the stalled frame";
  double waited = std::chrono::duration<double>(Clock::now() - t0).count();
  EXPECT_GE(waited, 0.5);
  EXPECT_LT(waited, 5.0);
  close(fd);
  // The server still answers a well-formed request.
  fd = Connect(path_);
  std::string q = NewClientQuery(client_, 11, 7);
  ASSERT_TRUE(SendFrame(fd, q, q.size()));
  Reply r = ReadReply(fd);
  ASSERT_TRUE(r.ok);
  EXPECT_EQ(r.status, 0u);
  close(fd);
  StopAndJoin();
}

}  // namespace
