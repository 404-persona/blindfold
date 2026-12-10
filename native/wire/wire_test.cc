#include "wire/wire.h"

#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <memory>
#include <random>
#include <string>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "gtest/gtest.h"
#include "hintless_simplepir/client.h"
#include "hintless_simplepir/database_hwy.h"
#include "hintless_simplepir/serialization.pb.h"
#include "hintless_simplepir/server.h"
#include "params/params.h"

namespace bf::wire {
namespace {

using hintless_pir::HintlessPirRequest;
using hintless_pir::HintlessPirResponse;
using hintless_pir::HintlessPirServerPublicParams;
using hintless_pir::hintless_simplepir::Client;
using hintless_pir::hintless_simplepir::Parameters;
using hintless_pir::hintless_simplepir::Server;

constexpr int64_t kRows = 128;
constexpr int64_t kCols = 64;

// Deterministic one-byte records so that two servers hold the same data.
std::string RecordAt(int64_t i) {
  return std::string(1, static_cast<char>((i * 7 + 3) & 0xFF));
}

std::unique_ptr<Server> MakeServer(const Parameters& params) {
  auto server = Server::Create(params);
  EXPECT_TRUE(server.ok()) << server.status();
  for (int64_t i = 0; i < params.db_rows * params.db_cols; ++i) {
    EXPECT_TRUE((*server)->GetDatabase()->Append(RecordAt(i)).ok());
  }
  return std::move(*server);
}

class WireTest : public ::testing::Test {
 protected:
  static void SetUpTestSuite() {
    params_ = new Parameters(bf::MakeParams(kRows, kCols));
    server_ = MakeServer(*params_).release();
    ASSERT_TRUE(server_->Preprocess().ok());
    auto client = Client::Create(*params_, server_->GetPublicParams());
    ASSERT_TRUE(client.ok()) << client.status();
    client_ = client->release();
  }
  static void TearDownTestSuite() {
    delete client_;
    delete server_;
    delete params_;
  }
  static Parameters* params_;
  static Server* server_;
  static Client* client_;
};

Parameters* WireTest::params_ = nullptr;
Server* WireTest::server_ = nullptr;
Client* WireTest::client_ = nullptr;

// Peak RSS in MB of a child process that only measures the frame lengths of a
// parameter set seen for the first time. The child starts from this (still
// small) process, so its peak is the probe's cost plus a few MB.
double ProbePeakMb(int64_t rows, int64_t cols) {
  pid_t pid = fork();
  if (pid == 0) {
    const Parameters p = bf::MakeParams(rows, cols);
    _exit(RequestLen(p) > 0 && ResponseLen(p) > 0 ? 0 : 1);
  }
  int status = 0;
  struct rusage ru {};
  if (pid < 0 || wait4(pid, &status, 0, &ru) != pid) return -1;
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return -1;
  return ru.ru_maxrss / 1024.0;  // kB on Linux
}

// The frame lengths are measured with a throw-away instance. It must stay
// small: every client (also the one in the browser, whose memory never
// shrinks) builds it once. A LinPIR server with the real rows_per_block (1024)
// precomputes 512 rotated pads and peaks at several hundred MB. Defined first,
// so the other tests have not grown this process yet.
TEST(WireProbeTest, LengthProbeIsSmall) {
  for (auto [rows, cols] : {std::pair<int64_t, int64_t>{128, 64}, {2048, 40960}}) {
    double mb = ProbePeakMb(rows, cols);
    ASSERT_GT(mb, 0) << rows << "x" << cols;
    EXPECT_LT(mb, 100) << rows << "x" << cols << ": probe peaked at " << mb << " MB";
  }
}

TEST_F(WireTest, RoundTripRequest) {
  auto req = client_->GenerateRequest(5);
  ASSERT_TRUE(req.ok()) << req.status();
  auto frame = EncodeRequest(*req, *params_, 42);
  ASSERT_TRUE(frame.ok()) << frame.status();
  auto decoded = DecodeRequest(*frame, *params_);
  ASSERT_TRUE(decoded.ok()) << decoded.status();
  EXPECT_EQ(decoded->second, 42u);
  EXPECT_EQ(decoded->first.SerializeAsString(), req->SerializeAsString());
  EXPECT_EQ(decoded->first.linpir_ct_bs_size(), req->linpir_ct_bs_size());
  EXPECT_EQ(decoded->first.linpir_gk_bs_size(), req->linpir_gk_bs_size());
  // The re-encoded frame is byte-identical.
  auto again = EncodeRequest(decoded->first, *params_, 42);
  ASSERT_TRUE(again.ok());
  EXPECT_EQ(*again, *frame);
}

TEST_F(WireTest, RoundTripResponse) {
  auto req = client_->GenerateRequest(3 * kCols + 9);
  ASSERT_TRUE(req.ok());
  auto resp = server_->HandleRequest(*req);
  ASSERT_TRUE(resp.ok()) << resp.status();
  auto frame = EncodeResponse(*resp, *params_);
  ASSERT_TRUE(frame.ok()) << frame.status();
  auto decoded = DecodeResponse(*frame, *params_);
  ASSERT_TRUE(decoded.ok()) << decoded.status();
  EXPECT_EQ(decoded->SerializeAsString(), resp->SerializeAsString());
  // The decoded response still decrypts to the right record.
  auto record = client_->RecoverRecord(*decoded);
  ASSERT_TRUE(record.ok()) << record.status();
  EXPECT_EQ(*record, RecordAt(3 * kCols + 9));
}

TEST_F(WireTest, RequestLenIsExactAndIndexIndependent) {
  const size_t want = RequestLen(*params_);
  ASSERT_GT(want, 0u);
  for (int64_t index : {int64_t{0}, kRows * kCols - 1, int64_t{777}}) {
    auto req = client_->GenerateRequest(index);
    ASSERT_TRUE(req.ok());
    auto frame = EncodeRequest(*req, *params_, 1);
    ASSERT_TRUE(frame.ok()) << frame.status();
    EXPECT_EQ(frame->size(), want) << "index " << index;
  }
}

TEST_F(WireTest, ResponseLenIsExact) {
  const size_t want = ResponseLen(*params_);
  ASSERT_GT(want, 0u);
  for (int64_t index : {int64_t{0}, kRows * kCols - 1, int64_t{1234}}) {
    auto req = client_->GenerateRequest(index);
    ASSERT_TRUE(req.ok());
    auto resp = server_->HandleRequest(*req);
    ASSERT_TRUE(resp.ok());
    auto frame = EncodeResponse(*resp, *params_);
    ASSERT_TRUE(frame.ok()) << frame.status();
    EXPECT_EQ(frame->size(), want) << "index " << index;
  }
}

// More than one block of rows: the response grows with the block count, and
// the length must still be predicted exactly.
TEST(WireMultiBlockTest, ResponseLenIsExactWithSeveralBlocks) {
  const Parameters params = bf::MakeParams(2100, 4);
  auto server = Server::CreateWithRandomDatabaseRecords(params);
  ASSERT_TRUE(server.ok()) << server.status();
  ASSERT_TRUE((*server)->Preprocess().ok());
  auto client = Client::Create(params, (*server)->GetPublicParams());
  ASSERT_TRUE(client.ok());
  auto req = (*client)->GenerateRequest(2099 * 4 + 3);
  ASSERT_TRUE(req.ok());
  auto resp = (*server)->HandleRequest(*req);
  ASSERT_TRUE(resp.ok()) << resp.status();
  auto rframe = EncodeResponse(*resp, params);
  ASSERT_TRUE(rframe.ok()) << rframe.status();
  EXPECT_EQ(rframe->size(), ResponseLen(params));
  auto qframe = EncodeRequest(*req, params, 0);
  ASSERT_TRUE(qframe.ok()) << qframe.status();
  EXPECT_EQ(qframe->size(), RequestLen(params));
}

TEST_F(WireTest, WrongLengthRejected) {
  auto req = client_->GenerateRequest(1);
  ASSERT_TRUE(req.ok());
  auto qframe = EncodeRequest(*req, *params_, 7);
  ASSERT_TRUE(qframe.ok());
  EXPECT_FALSE(DecodeRequest(qframe->substr(0, qframe->size() - 1), *params_).ok());
  EXPECT_FALSE(DecodeRequest(*qframe + std::string(1, '\0'), *params_).ok());
  EXPECT_FALSE(DecodeRequest("", *params_).ok());

  auto resp = server_->HandleRequest(*req);
  ASSERT_TRUE(resp.ok());
  auto rframe = EncodeResponse(*resp, *params_);
  ASSERT_TRUE(rframe.ok());
  EXPECT_FALSE(DecodeResponse(rframe->substr(0, rframe->size() - 1), *params_).ok());
  EXPECT_FALSE(DecodeResponse(*rframe + std::string(1, '\0'), *params_).ok());
  EXPECT_FALSE(DecodeResponse("", *params_).ok());
}

TEST_F(WireTest, BadHeaderRejected) {
  auto req = client_->GenerateRequest(1);
  ASSERT_TRUE(req.ok());
  auto qframe = EncodeRequest(*req, *params_, 7);
  ASSERT_TRUE(qframe.ok());
  std::string bad_magic = *qframe;
  bad_magic[0] = 'X';
  EXPECT_FALSE(DecodeRequest(bad_magic, *params_).ok());
  std::string bad_version = *qframe;
  bad_version[4] = 2;
  EXPECT_FALSE(DecodeRequest(bad_version, *params_).ok());
  // A request frame is not a response frame.
  auto resp = server_->HandleRequest(*req);
  ASSERT_TRUE(resp.ok());
  auto rframe = EncodeResponse(*resp, *params_);
  ASSERT_TRUE(rframe.ok());
  std::string bad_resp = *rframe;
  bad_resp[1] = 'Q';
  EXPECT_FALSE(DecodeResponse(bad_resp, *params_).ok());
}

TEST_F(WireTest, GarbageRejectedWithoutCrash) {
  std::mt19937_64 rng(12345);
  auto fill = [&](std::string& s, size_t from) {
    for (size_t i = from; i < s.size(); ++i) s[i] = static_cast<char>(rng());
  };
  const size_t qlen = RequestLen(*params_);
  const size_t rlen = ResponseLen(*params_);
  // Fully random frames of the right length.
  for (int i = 0; i < 1000; ++i) {
    std::string q(qlen, '\0');
    fill(q, 0);
    auto d = DecodeRequest(q, *params_);
    (void)d;  // an error or a parsed protobuf, never a crash
    std::string r(rlen, '\0');
    fill(r, 0);
    auto e = DecodeResponse(r, *params_);
    (void)e;
  }
  // Valid header, random body: exercises the length prefixes and the parsers.
  auto req = client_->GenerateRequest(2);
  ASSERT_TRUE(req.ok());
  auto qgood = EncodeRequest(*req, *params_, 1);
  ASSERT_TRUE(qgood.ok());
  for (int i = 0; i < 200; ++i) {
    std::string q = *qgood;
    fill(q, 16);
    (void)DecodeRequest(q, *params_);
  }
  // Valid frame with a few flipped bytes in the protobuf parts.
  for (int i = 0; i < 200; ++i) {
    std::string q = *qgood;
    for (int k = 0; k < 8; ++k) {
      q[16 + 4 * kCols + rng() % (q.size() - 16 - 4 * kCols)] ^=
          static_cast<char>(1 + rng() % 255);
    }
    (void)DecodeRequest(q, *params_);
  }
}

// Frames that survive DecodeRequest must never crash the server, whatever the
// polynomial contents. Mutations are applied to the parsed protobuf (wrong
// log_n, random out-of-range coefficients, wrong vector counts, missing or
// extra parts) and fed to HandleRequest directly and, when the length is
// unchanged, through the wire decoder.
TEST_F(WireTest, MalformedRequestsNeverCrashServer) {
  std::mt19937_64 rng(777);
  auto rand_bytes = [&](size_t n) {
    std::string b(n, '\0');
    for (auto& c : b) c = static_cast<char>(rng());
    return b;
  };
  auto base = client_->GenerateRequest(11);
  ASSERT_TRUE(base.ok());
  auto feed = [&](const HintlessPirRequest& r) {
    auto resp = server_->HandleRequest(r);  // non-OK status or a response
    (void)resp;
    auto frame = EncodeRequest(r, *params_, 1);
    if (frame.ok()) {
      auto d = DecodeRequest(*frame, *params_);
      if (d.ok()) (void)server_->HandleRequest(d->first);
    }
  };
  for (int iter = 0; iter < 60; ++iter) {
    HintlessPirRequest r = *base;
    const int kind = iter % 8;
    auto* ct = r.mutable_linpir_ct_bs(rng() % r.linpir_ct_bs_size());
    auto* gk = r.mutable_linpir_gk_bs(rng() % r.linpir_gk_bs_size());
    auto* target = (rng() & 1) ? ct : gk;
    switch (kind) {
      case 0:  // random coefficient bytes of the right size
        for (auto& v : *target->mutable_coeff_vectors()) v = rand_bytes(v.size());
        break;
      case 1:  // all-ones coefficients (above every modulus)
        for (auto& v : *target->mutable_coeff_vectors()) v.assign(v.size(), '\xff');
        break;
      case 2:  // wrong log_n
        target->set_log_n(static_cast<int>(rng() % 40) - 5);
        break;
      case 3:  // drop a coefficient vector
        target->mutable_coeff_vectors()->RemoveLast();
        break;
      case 4:  // extra coefficient vector
        *target->add_coeff_vectors() = rand_bytes(8);
        break;
      case 5:  // truncated coefficient vector
        target->mutable_coeff_vectors(0)->resize(
            target->coeff_vectors(0).size() / 2);
        break;
      case 6:  // wrong number of parts
        if (rng() & 1) r.mutable_linpir_gk_bs()->RemoveLast();
        else r.mutable_linpir_ct_bs()->RemoveLast();
        break;
      case 7:  // wrong LWE vector length
        r.mutable_ct_query_vector()->mutable_b_coeffs()->RemoveLast();
        break;
    }
    feed(r);
    if (kind == 2) {
      // Wrong degree: same length on the wire, must be rejected by the decoder.
      auto frame = EncodeRequest(r, *params_, 1);
      if (frame.ok()) EXPECT_FALSE(DecodeRequest(*frame, *params_).ok());
    }
  }
  // Empty request.
  (void)server_->HandleRequest(HintlessPirRequest());
  // The server still answers a good request afterwards.
  auto resp = server_->HandleRequest(*base);
  EXPECT_TRUE(resp.ok());
}

// The same for responses fed to the client's recovery.
TEST_F(WireTest, MalformedResponsesNeverCrashClient) {
  std::mt19937_64 rng(4242);
  auto rand_bytes = [&](size_t n) {
    std::string b(n, '\0');
    for (auto& c : b) c = static_cast<char>(rng());
    return b;
  };
  for (int iter = 0; iter < 40; ++iter) {
    auto req = client_->GenerateRequest(9);
    ASSERT_TRUE(req.ok());
    auto good = server_->HandleRequest(*req);
    ASSERT_TRUE(good.ok());
    HintlessPirResponse r = *good;
    auto* lp = r.mutable_linpir_responses(rng() % r.linpir_responses_size());
    auto* ct = lp->mutable_ct_inner_products(0)->mutable_ct_blocks(0);
    switch (iter % 8) {
      case 0:
        for (auto& p : *ct->mutable_components())
          for (auto& v : *p.mutable_coeff_vectors()) v = rand_bytes(v.size());
        break;
      case 1:
        for (auto& p : *ct->mutable_components())
          for (auto& v : *p.mutable_coeff_vectors()) v.assign(v.size(), '\xff');
        break;
      case 2:
        ct->mutable_components(0)->set_log_n(static_cast<int>(rng() % 40) - 5);
        break;
      case 3:
        ct->mutable_components()->RemoveLast();
        break;
      case 4:
        ct->clear_components();
        break;
      case 5:
        ct->mutable_components(0)->mutable_coeff_vectors()->RemoveLast();
        break;
      case 6:
        lp->clear_ct_inner_products();
        break;
      case 7:
        r.mutable_ct_records(0)->mutable_b_coeffs()->RemoveLast();
        break;
    }
    // The client only ever sees what DecodeResponse accepts. Structural
    // damage (log_n, vector counts) must be rejected there.
    auto frame = EncodeResponse(r, *params_);
    if (frame.ok()) {
      auto d = DecodeResponse(*frame, *params_);
      if (iter % 8 == 2) EXPECT_FALSE(d.ok()) << "iter " << iter;
      if (d.ok()) (void)client_->RecoverRows(*d, 0, kRows);
    } else {
      EXPECT_NE(iter % 8, 0);  // only content-only damage keeps the length
      EXPECT_NE(iter % 8, 1);
    }
    // And DecodeResponse rejects it when given as hand-built bytes too.
    EXPECT_FALSE(DecodeResponse(std::string(ResponseLen(*params_) - 1, 'x'),
                                *params_)
                     .ok());
  }
  // Empty response.
  (void)client_->RecoverRows(HintlessPirResponse(), 0, kRows);
}

TEST(WireSeedsTest, FixedSeedsGiveSamePad) {
  const Parameters params = bf::MakeParams(kRows, kCols);
  auto a = MakeServer(params);
  ASSERT_TRUE(a->Preprocess().ok());
  const HintlessPirServerPublicParams seeds = a->GetPublicParams();

  auto b = MakeServer(params);
  ASSERT_TRUE(b->PreprocessWithSeeds(seeds).ok());
  EXPECT_EQ(a->GetPublicParams().SerializeAsString(),
            b->GetPublicParams().SerializeAsString());

  // A client made from either server's public params decodes responses from
  // both servers.
  auto client_a = Client::Create(params, a->GetPublicParams());
  auto client_b = Client::Create(params, b->GetPublicParams());
  ASSERT_TRUE(client_a.ok() && client_b.ok());
  const int64_t index = 17 * kCols + 40;
  // A client's per-request secret is used up by one recovery, so every
  // (client, server) pair gets its own request.
  for (auto* client : {client_a->get(), client_b->get()}) {
    for (Server* server : {a.get(), b.get()}) {
      auto req = client->GenerateRequest(index);
      ASSERT_TRUE(req.ok());
      auto resp = server->HandleRequest(*req);
      ASSERT_TRUE(resp.ok()) << resp.status();
      auto record = client->RecoverRecord(*resp);
      ASSERT_TRUE(record.ok()) << record.status();
      EXPECT_EQ(*record, RecordAt(index));
    }
  }

  // Fresh preprocessing without seeds gives different public params.
  auto c = MakeServer(params);
  ASSERT_TRUE(c->Preprocess().ok());
  EXPECT_NE(c->GetPublicParams().SerializeAsString(),
            a->GetPublicParams().SerializeAsString());

  // Seeds that do not match the parameters are rejected.
  HintlessPirServerPublicParams bad = seeds;
  bad.clear_prng_seed_linpir_ct_pads();
  auto d = MakeServer(params);
  EXPECT_FALSE(d->PreprocessWithSeeds(bad).ok());
}

TEST_F(WireTest, RecoverRowsMatchesDatabase) {
  const int64_t col = 5;
  auto req = client_->GenerateRequest(col);  // row 0, column 5
  ASSERT_TRUE(req.ok());
  auto resp = server_->HandleRequest(*req);
  ASSERT_TRUE(resp.ok());
  auto rows = client_->RecoverRows(*resp, 0, kRows);
  ASSERT_TRUE(rows.ok()) << rows.status();
  ASSERT_EQ(rows->size(), static_cast<size_t>(kRows));
  for (int64_t r = 0; r < kRows; ++r) {
    auto want = server_->GetDatabase()->Record(r * kCols + col);
    ASSERT_TRUE(want.ok());
    EXPECT_EQ(rows->substr(r, 1), *want) << "row " << r;
  }
  // A sub-range gives the matching slice (each recovery needs a fresh request),
  // and bad ranges are rejected.
  auto req2 = client_->GenerateRequest(col);
  ASSERT_TRUE(req2.ok());
  auto resp2 = server_->HandleRequest(*req2);
  ASSERT_TRUE(resp2.ok());
  auto part = client_->RecoverRows(*resp2, 10, 5);
  ASSERT_TRUE(part.ok()) << part.status();
  EXPECT_EQ(*part, rows->substr(10, 5));
  EXPECT_FALSE(client_->RecoverRows(*resp2, 120, 9).ok());
  EXPECT_FALSE(client_->RecoverRows(*resp2, -1, 1).ok());
}

}  // namespace
}  // namespace bf::wire
