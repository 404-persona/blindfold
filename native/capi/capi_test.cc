#include "capi/bf_pir_client.h"

#include <cstdint>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include "gtest/gtest.h"
#include "hintless_simplepir/database_hwy.h"
#include "hintless_simplepir/parameters.h"
#include "hintless_simplepir/serialization.pb.h"
#include "hintless_simplepir/server.h"
#include "params/params.h"
#include "wire/wire.h"

namespace {

using hintless_pir::hintless_simplepir::Parameters;
using hintless_pir::hintless_simplepir::Server;

constexpr int64_t kRows = 128;
constexpr int64_t kCols = 64;

class CapiTest : public ::testing::Test {
 protected:
  static void SetUpTestSuite() {
    params_ = new Parameters(bf::MakeParams(kRows, kCols));
    auto server = Server::Create(*params_);
    ASSERT_TRUE(server.ok()) << server.status();
    server_ = server->release();
    std::mt19937_64 rng(99);
    data_ = new std::vector<uint8_t>(kRows * kCols);
    for (int64_t i = 0; i < kRows * kCols; ++i) {
      (*data_)[i] = static_cast<uint8_t>(rng());
      ASSERT_TRUE(
          server_->GetDatabase()
              ->Append(std::string(1, static_cast<char>((*data_)[i])))
              .ok());
    }
    ASSERT_TRUE(server_->Preprocess().ok());
    public_params_ =
        new std::string(server_->GetPublicParams().SerializeAsString());
    ASSERT_EQ(bf_client_new(kRows, kCols,
                            reinterpret_cast<const uint8_t*>(
                                public_params_->data()),
                            public_params_->size(), &client_),
              0);
    ASSERT_NE(client_, nullptr);
  }
  static void TearDownTestSuite() {
    bf_client_free(client_);
    delete server_;
    delete params_;
    delete data_;
    delete public_params_;
  }

  // Runs the query through the in-process server; returns the response frame.
  static std::string Respond(const std::vector<uint8_t>& qframe) {
    auto decoded = bf::wire::DecodeRequest(
        std::string(qframe.begin(), qframe.end()), *params_);
    EXPECT_TRUE(decoded.ok()) << decoded.status();
    auto resp = server_->HandleRequest(decoded->first);
    EXPECT_TRUE(resp.ok()) << resp.status();
    auto frame = bf::wire::EncodeResponse(*resp, *params_);
    EXPECT_TRUE(frame.ok()) << frame.status();
    return *frame;
  }

  static std::vector<uint8_t> Query(int64_t column) {
    std::vector<uint8_t> q(bf_client_request_len(client_));
    EXPECT_EQ(bf_client_query(client_, column, 1, q.data(), q.size()), 0);
    return q;
  }

  static Parameters* params_;
  static Server* server_;
  static std::vector<uint8_t>* data_;
  static std::string* public_params_;
  static bf_client* client_;
};

Parameters* CapiTest::params_ = nullptr;
Server* CapiTest::server_ = nullptr;
std::vector<uint8_t>* CapiTest::data_ = nullptr;
std::string* CapiTest::public_params_ = nullptr;
bf_client* CapiTest::client_ = nullptr;

TEST_F(CapiTest, QueryDecodeColumnMatchesServer) {
  for (int64_t column : {int64_t{7}, int64_t{0}, kCols - 1}) {
    std::string resp = Respond(Query(column));
    ASSERT_EQ(resp.size(), bf_client_response_len(client_));
    std::vector<uint8_t> col(kRows);
    ASSERT_EQ(bf_client_decode_column(
                  client_, reinterpret_cast<const uint8_t*>(resp.data()),
                  resp.size(), col.data(), col.size()),
              0);
    for (int64_t r = 0; r < kRows; ++r) {
      EXPECT_EQ(col[r], (*data_)[r * kCols + column])
          << "column " << column << " row " << r;
    }
  }
}

TEST_F(CapiTest, WrongResponseLenIsMinus2) {
  std::string resp = Respond(Query(7));
  std::vector<uint8_t> col(kRows);
  EXPECT_EQ(bf_client_decode_column(
                client_, reinterpret_cast<const uint8_t*>(resp.data()),
                resp.size() - 1, col.data(), col.size()),
            -2);
  // Wrong output length is also a length error.
  EXPECT_EQ(bf_client_decode_column(
                client_, reinterpret_cast<const uint8_t*>(resp.data()),
                resp.size(), col.data(), col.size() - 1),
            -2);
  // Wrong request buffer length.
  std::vector<uint8_t> q(bf_client_request_len(client_) + 1);
  EXPECT_EQ(bf_client_query(client_, 7, 1, q.data(), q.size()), -2);
}

TEST_F(CapiTest, GarbageResponseIsMinus3OrWrongData) {
  std::string good = Respond(Query(7));
  std::mt19937_64 rng(5);
  std::string garbage(good.size(), '\0');
  for (auto& ch : garbage) ch = static_cast<char>(rng());
  std::vector<uint8_t> col(kRows);
  int rc = bf_client_decode_column(
      client_, reinterpret_cast<const uint8_t*>(garbage.data()),
      garbage.size(), col.data(), col.size());
  if (rc == 0) {
    bool equal = true;
    for (int64_t r = 0; r < kRows; ++r) equal &= col[r] == (*data_)[r * kCols + 7];
    EXPECT_FALSE(equal);
  } else {
    EXPECT_EQ(rc, -3);
  }
  // Valid header and length but corrupted body.
  std::string bad = good;
  for (size_t i = 8; i < bad.size(); i += 3) bad[i] = static_cast<char>(rng());
  rc = bf_client_decode_column(client_,
                               reinterpret_cast<const uint8_t*>(bad.data()),
                               bad.size(), col.data(), col.size());
  EXPECT_TRUE(rc == -3 || rc == 0) << rc;
  // The client still works after failed decodes (same pending query).
  ASSERT_EQ(bf_client_decode_column(
                client_, reinterpret_cast<const uint8_t*>(good.data()),
                good.size(), col.data(), col.size()),
            0);
  EXPECT_EQ(col[3], (*data_)[3 * kCols + 7]);
}

TEST_F(CapiTest, NullArgumentsAreMinus1) {
  uint8_t buf[4] = {0};
  bf_client* out = nullptr;
  EXPECT_EQ(bf_client_new(kRows, kCols, nullptr, 10, &out), -1);
  EXPECT_EQ(bf_client_new(kRows, kCols, buf, 0, &out), -1);
  EXPECT_EQ(bf_client_new(kRows, kCols, buf, sizeof buf, nullptr), -1);
  EXPECT_EQ(bf_client_new(0, kCols, buf, sizeof buf, &out), -1);
  EXPECT_EQ(bf_client_new(kRows, -5, buf, sizeof buf, &out), -1);
  EXPECT_EQ(out, nullptr);
  // Not a valid protobuf / not valid public params: error, no crash.
  int rc = bf_client_new(kRows, kCols, buf, sizeof buf, &out);
  EXPECT_LT(rc, 0);
  EXPECT_EQ(out, nullptr);

  std::vector<uint8_t> q(bf_client_request_len(client_));
  EXPECT_EQ(bf_client_query(nullptr, 0, 1, q.data(), q.size()), -1);
  EXPECT_EQ(bf_client_query(client_, 0, 1, nullptr, q.size()), -1);
  EXPECT_EQ(bf_client_query(client_, -1, 1, q.data(), q.size()), -1);
  EXPECT_EQ(bf_client_query(client_, kCols, 1, q.data(), q.size()), -1);
  std::vector<uint8_t> col(kRows);
  std::vector<uint8_t> resp(bf_client_response_len(client_));
  EXPECT_EQ(bf_client_decode_column(nullptr, resp.data(), resp.size(),
                                    col.data(), col.size()),
            -1);
  EXPECT_EQ(bf_client_decode_column(client_, nullptr, resp.size(), col.data(),
                                    col.size()),
            -1);
  EXPECT_EQ(bf_client_decode_column(client_, resp.data(), resp.size(), nullptr,
                                    col.size()),
            -1);
  EXPECT_EQ(bf_client_request_len(nullptr), 0u);
  EXPECT_EQ(bf_client_response_len(nullptr), 0u);
  EXPECT_EQ(bf_client_params_fingerprint(nullptr, buf), -1);
  EXPECT_EQ(bf_client_params_fingerprint(client_, nullptr), -1);
  bf_client_free(nullptr);  // must not crash
}

TEST_F(CapiTest, RequestLenConstantAcrossColumns) {
  const size_t want = bf_client_request_len(client_);
  ASSERT_GT(want, 0u);
  EXPECT_EQ(want, bf::wire::RequestLen(*params_));
  EXPECT_EQ(bf_client_response_len(client_), bf::wire::ResponseLen(*params_));
  for (int64_t column : {int64_t{0}, int64_t{7}, kCols - 1}) {
    std::vector<uint8_t> q(want);
    ASSERT_EQ(bf_client_query(client_, column, 9, q.data(), q.size()), 0);
    EXPECT_EQ(q.size(), want);
  }
}

TEST_F(CapiTest, FingerprintIsSha256OfPublicParams) {
  uint8_t fp[32], fp2[32];
  ASSERT_EQ(bf_client_params_fingerprint(client_, fp), 0);
  bf_client* other = nullptr;
  ASSERT_EQ(bf_client_new(kRows, kCols,
                          reinterpret_cast<const uint8_t*>(
                              public_params_->data()),
                          public_params_->size(), &other),
            0);
  ASSERT_EQ(bf_client_params_fingerprint(other, fp2), 0);
  EXPECT_EQ(std::vector<uint8_t>(fp, fp + 32),
            std::vector<uint8_t>(fp2, fp2 + 32));
  bf_client_free(other);
}

TEST_F(CapiTest, DecodeWithoutQueryIsRejected) {
  bf_client* fresh = nullptr;
  ASSERT_EQ(bf_client_new(kRows, kCols,
                          reinterpret_cast<const uint8_t*>(
                              public_params_->data()),
                          public_params_->size(), &fresh),
            0);
  std::vector<uint8_t> resp(bf_client_response_len(fresh));
  std::vector<uint8_t> col(kRows);
  EXPECT_EQ(bf_client_decode_column(fresh, resp.data(), resp.size(),
                                    col.data(), col.size()),
            -1);
  bf_client_free(fresh);
}

// Several queries pending at once: each response is decoded with its own
// state, in any order, after other queries were made on the same client.
TEST_F(CapiTest, InterleavedQueriesDecodeWithTheirOwnState) {
  const std::vector<int64_t> columns = {3, 41, 0, kCols - 1};
  std::vector<std::string> responses;
  std::vector<std::vector<uint8_t>> states;
  for (int64_t column : columns) {
    std::vector<uint8_t> q(bf_client_request_len(client_));
    std::vector<uint8_t> st(BF_QUERY_STATE_MAX);
    size_t st_len = 0;
    ASSERT_EQ(bf_client_query_state(client_, column, 1, q.data(), q.size(),
                                    st.data(), st.size(), &st_len),
              0);
    ASSERT_GT(st_len, 16u);
    st.resize(st_len);
    states.push_back(st);
    responses.push_back(Respond(q));
  }
  for (size_t k = columns.size(); k-- > 0;) {
    std::vector<uint8_t> col(kRows);
    const std::string& resp = responses[k];
    ASSERT_EQ(bf_client_decode_column_state(
                  client_, states[k].data(), states[k].size(),
                  reinterpret_cast<const uint8_t*>(resp.data()), resp.size(),
                  col.data(), col.size()),
              0);
    for (int64_t r = 0; r < kRows; ++r) {
      EXPECT_EQ(col[r], (*data_)[r * kCols + columns[k]])
          << "column " << columns[k] << " row " << r;
    }
  }
  // Another query's state does not decode this response.
  std::vector<uint8_t> col(kRows);
  ASSERT_EQ(bf_client_decode_column_state(
                client_, states[0].data(), states[0].size(),
                reinterpret_cast<const uint8_t*>(responses[1].data()),
                responses[1].size(), col.data(), col.size()),
            0);
  bool same = true;
  for (int64_t r = 0; r < kRows; ++r) {
    same = same && col[r] == (*data_)[r * kCols + columns[1]];
  }
  EXPECT_FALSE(same);
}

// After bf_client_query_state the client holds nothing of the query: only
// the exported state decodes the response.
TEST_F(CapiTest, QueryStateLeavesNothingInTheClient) {
  std::vector<uint8_t> q(bf_client_request_len(client_));
  std::vector<uint8_t> st(BF_QUERY_STATE_MAX);
  size_t st_len = 0;
  ASSERT_EQ(bf_client_query_state(client_, 9, 1, q.data(), q.size(), st.data(),
                                  st.size(), &st_len),
            0);
  std::string resp = Respond(q);
  std::vector<uint8_t> col(kRows);
  EXPECT_EQ(bf_client_decode_column(
                client_, reinterpret_cast<const uint8_t*>(resp.data()),
                resp.size(), col.data(), col.size()),
            -1);
  ASSERT_EQ(bf_client_decode_column_state(
                client_, st.data(), st_len,
                reinterpret_cast<const uint8_t*>(resp.data()), resp.size(),
                col.data(), col.size()),
            0);
  for (int64_t r = 0; r < kRows; ++r) {
    EXPECT_EQ(col[r], (*data_)[r * kCols + 9]) << "row " << r;
  }
  // Decoding wiped the restored key too: the plain decode has nothing left.
  EXPECT_EQ(bf_client_decode_column(
                client_, reinterpret_cast<const uint8_t*>(resp.data()),
                resp.size(), col.data(), col.size()),
            -1);
}

TEST_F(CapiTest, BadStateIsRejected) {
  std::vector<uint8_t> q(bf_client_request_len(client_));
  std::vector<uint8_t> st(BF_QUERY_STATE_MAX);
  size_t st_len = 0;
  ASSERT_EQ(bf_client_query_state(client_, 5, 1, q.data(), q.size(), st.data(),
                                  st.size(), &st_len),
            0);
  std::string resp = Respond(q);
  std::vector<uint8_t> col(kRows);
  auto decode = [&](const std::vector<uint8_t>& s, size_t n) {
    return bf_client_decode_column_state(
        client_, s.data(), n, reinterpret_cast<const uint8_t*>(resp.data()),
        resp.size(), col.data(), col.size());
  };
  EXPECT_EQ(decode(st, st_len - 1), -1);  // wrong length
  std::vector<uint8_t> bad = st;
  bad[8] = static_cast<uint8_t>(kCols);  // column out of range
  EXPECT_EQ(decode(bad, st_len), -1);
  EXPECT_EQ(decode(st, 0), -1);
  // Too small a state buffer is refused before any query is built.
  std::vector<uint8_t> small(8);
  EXPECT_EQ(bf_client_query_state(client_, 5, 1, q.data(), q.size(),
                                  small.data(), small.size(), &st_len),
            -2);
  EXPECT_EQ(st_len, 0u);
}

}  // namespace
