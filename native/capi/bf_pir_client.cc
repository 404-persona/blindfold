#include "capi/bf_pir_client.h"

#include <openssl/mem.h>
#include <openssl/sha.h>

#include <cstring>
#include <exception>
#include <memory>
#include <string>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "hintless_simplepir/client.h"
#include "hintless_simplepir/parameters.h"
#include "hintless_simplepir/serialization.pb.h"
#include "params/params.h"
#include "wire/wire.h"

struct bf_client {
  hintless_pir::hintless_simplepir::Parameters params;
  std::unique_ptr<hintless_pir::hintless_simplepir::Client> client;
  std::string public_params;
  uint8_t fingerprint[SHA256_DIGEST_LENGTH];
  size_t request_len = 0;
  size_t response_len = 0;
  bool pending = false;
};

namespace {

// Upper bound against absurd shapes (and int overflow in rows * cols).
constexpr int64_t kMaxDim = int64_t{1} << 24;

// Wipes a secret held in a std::string before it is freed.
void Wipe(std::string& s) {
  if (!s.empty()) OPENSSL_cleanse(s.data(), s.size());
}

int Guard(int (*fn)(void*), void* arg) {
  try {
    return fn(arg);
  } catch (...) {
    return BF_ERR_INTERNAL;
  }
}

template <typename F>
int Run(F&& f) {
  auto thunk = [](void* p) -> int { return (*static_cast<F*>(p))(); };
  return Guard(thunk, &f);
}

}  // namespace

extern "C" {

int bf_client_new(int64_t rows, int64_t cols, const uint8_t* public_params,
                  size_t public_params_len, bf_client** out) {
  if (out == nullptr) return BF_ERR_INVALID_ARG;
  *out = nullptr;
  if (public_params == nullptr || public_params_len == 0 || rows <= 0 ||
      cols <= 0 || rows > kMaxDim || cols > kMaxDim) {
    return BF_ERR_INVALID_ARG;
  }
  return Run([&]() -> int {
    auto c = std::make_unique<bf_client>();
    c->params = bf::MakeParams(rows, cols);
    c->public_params.assign(reinterpret_cast<const char*>(public_params),
                            public_params_len);
    hintless_pir::HintlessPirServerPublicParams pp;
    if (!pp.ParseFromString(c->public_params)) return BF_ERR_DECODE;
    auto client =
        hintless_pir::hintless_simplepir::Client::Create(c->params, pp);
    if (!client.ok()) {
      return absl::IsInvalidArgument(client.status()) ? BF_ERR_DECODE
                                                      : BF_ERR_INTERNAL;
    }
    c->client = std::move(*client);
    c->request_len = bf::wire::RequestLen(c->params);
    c->response_len = bf::wire::ResponseLen(c->params);
    if (c->request_len == 0 || c->response_len == 0) return BF_ERR_INTERNAL;
    SHA256(public_params, public_params_len, c->fingerprint);
    *out = c.release();
    return BF_OK;
  });
}

void bf_client_free(bf_client* c) {
  try {
    delete c;
  } catch (...) {
  }
}

size_t bf_client_request_len(const bf_client* c) {
  return c == nullptr ? 0 : c->request_len;
}

size_t bf_client_response_len(const bf_client* c) {
  return c == nullptr ? 0 : c->response_len;
}

int bf_client_params_fingerprint(const bf_client* c, uint8_t out[32]) {
  if (c == nullptr || out == nullptr) return BF_ERR_INVALID_ARG;
  std::memcpy(out, c->fingerprint, SHA256_DIGEST_LENGTH);
  return BF_OK;
}

int bf_client_query(bf_client* c, int64_t column, uint64_t db_version,
                    uint8_t* out, size_t out_len) {
  if (c == nullptr || out == nullptr) return BF_ERR_INVALID_ARG;
  if (column < 0 || column >= c->params.db_cols) return BF_ERR_INVALID_ARG;
  if (out_len != c->request_len) return BF_ERR_WRONG_LEN;
  return Run([&]() -> int {
    c->pending = false;
    auto req = c->client->GenerateRequest(column);  // row 0, column `column`
    if (!req.ok()) return BF_ERR_INTERNAL;
    auto frame = bf::wire::EncodeRequest(*req, c->params, db_version);
    if (!frame.ok()) return BF_ERR_INTERNAL;
    if (frame->size() != c->request_len) return BF_ERR_INTERNAL;
    std::memcpy(out, frame->data(), frame->size());
    c->pending = true;
    return BF_OK;
  });
}

int bf_client_query_state(bf_client* c, int64_t column, uint64_t db_version,
                          uint8_t* out, size_t out_len, uint8_t* state_out,
                          size_t state_cap, size_t* state_len) {
  if (state_out == nullptr || state_len == nullptr) return BF_ERR_INVALID_ARG;
  *state_len = 0;
  if (state_cap < BF_QUERY_STATE_MAX) return BF_ERR_WRONG_LEN;
  int rc = bf_client_query(c, column, db_version, out, out_len);
  if (rc != BF_OK) return rc;
  return Run([&]() -> int {
    std::string state = c->client->ExportRequestState();
    if (state.empty() || state.size() > state_cap) {
      Wipe(state);
      return BF_ERR_INTERNAL;
    }
    std::memcpy(state_out, state.data(), state.size());
    *state_len = state.size();
    Wipe(state);
    // The caller holds the state now: nothing of this query's secret stays
    // in the client while other queries are prepared.
    c->client->ClearRequestState();
    c->pending = false;
    return BF_OK;
  });
}

int bf_client_decode_column_state(bf_client* c, const uint8_t* state,
                                  size_t state_len, const uint8_t* response,
                                  size_t response_len, uint8_t* out_rows,
                                  size_t out_len) {
  if (c == nullptr || state == nullptr || response == nullptr ||
      out_rows == nullptr || state_len == 0 || state_len > BF_QUERY_STATE_MAX) {
    return BF_ERR_INVALID_ARG;
  }
  if (response_len != c->response_len ||
      out_len != static_cast<size_t>(c->params.db_rows)) {
    return BF_ERR_WRONG_LEN;
  }
  int rc = Run([&]() -> int {
    auto st = c->client->ImportRequestState(absl::string_view(
        reinterpret_cast<const char*>(state), state_len));
    return st.ok() ? BF_OK : BF_ERR_INVALID_ARG;
  });
  if (rc != BF_OK) {
    // A failed import may have replaced some LinPIR keys: no pending query
    // from bf_client_query can be decoded any more.
    c->pending = false;
    return rc;
  }
  c->pending = true;
  rc = bf_client_decode_column(c, response, response_len, out_rows, out_len);
  // The imported seed is not needed any more, whatever the outcome.
  c->pending = false;
  Run([&]() -> int {
    c->client->ClearRequestState();
    return BF_OK;
  });
  return rc;
}

int bf_client_decode_column(bf_client* c, const uint8_t* response,
                            size_t response_len, uint8_t* out_rows,
                            size_t out_len) {
  if (c == nullptr || response == nullptr || out_rows == nullptr) {
    return BF_ERR_INVALID_ARG;
  }
  if (response_len != c->response_len ||
      out_len != static_cast<size_t>(c->params.db_rows)) {
    return BF_ERR_WRONG_LEN;
  }
  if (!c->pending) return BF_ERR_INVALID_ARG;  // no query to decode against
  return Run([&]() -> int {
    auto resp = bf::wire::DecodeResponse(
        absl::string_view(reinterpret_cast<const char*>(response),
                          response_len),
        c->params);
    if (!resp.ok()) return BF_ERR_DECODE;
    auto rows = c->client->RecoverRows(*resp, 0, c->params.db_rows);
    if (!rows.ok()) return BF_ERR_DECODE;
    if (rows->size() != out_len) return BF_ERR_INTERNAL;
    std::memcpy(out_rows, rows->data(), rows->size());
    c->pending = false;
    // Wipe the decoded query's LinPIR seed.
    c->client->ClearRequestState();
    return BF_OK;
  });
}

}  // extern "C"
