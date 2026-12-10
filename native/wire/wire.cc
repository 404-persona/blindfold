#include "wire/wire.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_join.h"
#include "hintless_simplepir/client.h"
#include "hintless_simplepir/server.h"
#include "linpir/serialization.pb.h"

namespace bf::wire {
namespace {

constexpr char kRequestMagic[4] = {'B', 'F', 'Q', '1'};
constexpr char kResponseMagic[4] = {'B', 'F', 'R', '1'};
constexpr size_t kRequestHeaderLen = 16;
constexpr size_t kResponseHeaderLen = 8;

// Serialized sizes of the protobuf parts, which depend only on `Parameters`.
struct Layout {
  size_t num_shards = 0;
  std::vector<size_t> ct_len;    // linpir_ct_bs
  std::vector<size_t> gk_len;    // linpir_gk_bs
  std::vector<size_t> resp_len;  // linpir_responses
  // Reference shapes from the probe, used to reject structurally invalid
  // messages before they reach the HintlessPIR library.
  HintlessPirRequest ref_request;
  hintless_pir::HintlessPirResponse ref_response;
  size_t num_blocks = 0;
};

int64_t NumShards(const Parameters& p) {
  return (p.db_record_bit_size + p.lwe_plaintext_bit_size - 1) /
         p.lwe_plaintext_bit_size;
}

absl::Status CheckParams(const Parameters& p) {
  if (p.db_rows < 1 || p.db_cols < 1 || p.db_record_bit_size < 1 ||
      p.lwe_plaintext_bit_size < 1 || p.linpir_params.ts.empty() ||
      p.linpir_params.rows_per_block < 1 || p.lwe_modulus_bit_size != 32) {
    return absl::InvalidArgumentError("Invalid parameters.");
  }
  return absl::OkStatus();
}

std::string CacheKey(const Parameters& p) {
  const auto& l = p.linpir_params;
  return absl::StrCat(p.db_rows, ",", p.db_cols, ",", p.db_record_bit_size, ",",
                      p.lwe_secret_dim, ",", p.lwe_modulus_bit_size, ",",
                      p.lwe_plaintext_bit_size, ",", p.lwe_error_variance, ",",
                      static_cast<int>(p.prng_type), "|", l.log_n, ",",
                      absl::StrJoin(l.qs, ":"), ",", absl::StrJoin(l.ts, ":"),
                      ",", absl::StrJoin(l.gadget_log_bs, ":"), ",",
                      l.error_variance, ",", l.rows_per_block);
}

// Measures the serialized parts with a small real instance. The part sizes do
// not depend on the number of columns, on how many row blocks there are or on
// the block height (rows_per_block only sets how many rotations LinPIR
// computes, never the shape of a ciphertext or key), so the probe uses one
// tiny block and a few columns; the response size for the real number of
// blocks is then composed from the probed ciphertext. With the real block
// height (1024) the probe's LinPIR server would precompute 512 rotated pads
// and peak near 600 MB, which every client (also the browser's, whose memory
// never shrinks) would pay once.
constexpr int kProbeRowsPerBlock = 2;

absl::StatusOr<Layout> ComputeLayout(const Parameters& params) {
  using hintless_pir::LinPirResponse;
  using hintless_pir::hintless_simplepir::Client;
  using hintless_pir::hintless_simplepir::Server;
  if (auto st = CheckParams(params); !st.ok()) return st;

  Parameters probe = params;
  probe.linpir_params.rows_per_block = kProbeRowsPerBlock;
  probe.db_rows = std::min<int64_t>(params.db_rows, kProbeRowsPerBlock);
  probe.db_cols = std::min<int64_t>(params.db_cols, 8);

  auto server = Server::Create(probe);
  if (!server.ok()) return server.status();
  if (auto st = (*server)->Preprocess(); !st.ok()) return st;
  auto client = Client::Create(probe, (*server)->GetPublicParams());
  if (!client.ok()) return client.status();
  auto request = (*client)->GenerateRequest(0);
  if (!request.ok()) return request.status();
  auto response = (*server)->HandleRequest(*request);
  if (!response.ok()) return response.status();

  Layout layout;
  layout.num_shards = static_cast<size_t>(NumShards(params));
  layout.ref_request = *request;
  layout.ref_response = *response;
  for (const auto& p : request->linpir_ct_bs()) {
    layout.ct_len.push_back(p.ByteSizeLong());
  }
  for (const auto& p : request->linpir_gk_bs()) {
    layout.gk_len.push_back(p.ByteSizeLong());
  }
  const int64_t blocks =
      (params.db_rows + params.linpir_params.rows_per_block - 1) /
      params.linpir_params.rows_per_block;
  if (static_cast<size_t>(response->linpir_responses_size()) !=
      params.linpir_params.ts.size()) {
    return absl::InternalError("Unexpected number of LinPIR responses.");
  }
  layout.num_blocks = static_cast<size_t>(blocks);
  for (const LinPirResponse& r : response->linpir_responses()) {
    if (static_cast<size_t>(r.ct_inner_products_size()) != layout.num_shards ||
        r.ct_inner_products(0).ct_blocks_size() != 1) {
      return absl::InternalError("Unexpected LinPIR response structure.");
    }
    LinPirResponse composed;
    for (size_t s = 0; s < layout.num_shards; ++s) {
      auto* inner = composed.add_ct_inner_products();
      for (int64_t b = 0; b < blocks; ++b) {
        *inner->add_ct_blocks() = r.ct_inner_products(0).ct_blocks(0);
      }
    }
    layout.resp_len.push_back(composed.ByteSizeLong());
  }
  return layout;
}

using LayoutPtr = std::shared_ptr<const Layout>;

absl::StatusOr<LayoutPtr> GetLayout(const Parameters& params) {
  static std::mutex mu;
  static auto* cache = new std::map<std::string, LayoutPtr>();
  const std::string key = CacheKey(params);
  std::lock_guard<std::mutex> lock(mu);
  if (auto it = cache->find(key); it != cache->end()) return it->second;
  auto layout = ComputeLayout(params);
  if (!layout.ok()) return layout.status();
  LayoutPtr ptr = std::make_shared<const Layout>(std::move(*layout));
  cache->emplace(key, ptr);
  return ptr;
}

// A polynomial must have the same degree, form and coefficient vector sizes as
// the reference. (Coefficient values are range-checked by the library.)
bool PolyShapeMatches(const rlwe::SerializedRnsPolynomial& p,
                      const rlwe::SerializedRnsPolynomial& ref) {
  if (p.log_n() != ref.log_n() || p.is_ntt() != ref.is_ntt() ||
      p.coeff_vectors_size() != ref.coeff_vectors_size()) {
    return false;
  }
  for (int i = 0; i < ref.coeff_vectors_size(); ++i) {
    if (p.coeff_vectors(i).size() != ref.coeff_vectors(i).size()) return false;
  }
  return true;
}

bool CtShapeMatches(const rlwe::SerializedRnsRlweCiphertext& c,
                    const rlwe::SerializedRnsRlweCiphertext& ref) {
  if (c.components_size() != ref.components_size() ||
      c.power_of_s() != ref.power_of_s() || !c.has_error() ||
      !std::isfinite(c.error())) {
    return false;
  }
  for (int i = 0; i < ref.components_size(); ++i) {
    if (!PolyShapeMatches(c.components(i), ref.components(i))) return false;
  }
  return true;
}

absl::Status ValidateRequest(const HintlessPirRequest& r, const Layout& l) {
  if (r.linpir_ct_bs_size() != l.ref_request.linpir_ct_bs_size() ||
      r.linpir_gk_bs_size() != l.ref_request.linpir_gk_bs_size()) {
    return absl::InvalidArgumentError("Wrong number of LinPIR parts.");
  }
  for (int i = 0; i < r.linpir_ct_bs_size(); ++i) {
    if (!PolyShapeMatches(r.linpir_ct_bs(i), l.ref_request.linpir_ct_bs(i))) {
      return absl::InvalidArgumentError("Malformed LinPIR ciphertext.");
    }
  }
  for (int i = 0; i < r.linpir_gk_bs_size(); ++i) {
    if (!PolyShapeMatches(r.linpir_gk_bs(i), l.ref_request.linpir_gk_bs(i))) {
      return absl::InvalidArgumentError("Malformed Galois key.");
    }
  }
  return absl::OkStatus();
}

absl::Status ValidateResponse(const HintlessPirResponse& r, const Layout& l) {
  if (static_cast<size_t>(r.linpir_responses_size()) != l.resp_len.size()) {
    return absl::InvalidArgumentError("Wrong number of LinPIR responses.");
  }
  const auto& ref_ct = l.ref_response.linpir_responses(0)
                           .ct_inner_products(0)
                           .ct_blocks(0);
  for (const auto& lr : r.linpir_responses()) {
    if (static_cast<size_t>(lr.ct_inner_products_size()) != l.num_shards) {
      return absl::InvalidArgumentError("Wrong number of shards.");
    }
    for (const auto& ip : lr.ct_inner_products()) {
      if (static_cast<size_t>(ip.ct_blocks_size()) != l.num_blocks) {
        return absl::InvalidArgumentError("Wrong number of blocks.");
      }
      for (const auto& ct : ip.ct_blocks()) {
        if (!CtShapeMatches(ct, ref_ct)) {
          return absl::InvalidArgumentError("Malformed ciphertext.");
        }
      }
    }
  }
  return absl::OkStatus();
}

void PutU32(std::string& out, uint32_t v) {
  for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>(v >> (8 * i)));
}

void PutU64(std::string& out, uint64_t v) {
  for (int i = 0; i < 8; ++i) out.push_back(static_cast<char>(v >> (8 * i)));
}

uint32_t GetU32(absl::string_view in, size_t pos) {
  uint32_t v = 0;
  for (int i = 0; i < 4; ++i) {
    v |= static_cast<uint32_t>(static_cast<uint8_t>(in[pos + i])) << (8 * i);
  }
  return v;
}

uint64_t GetU64(absl::string_view in, size_t pos) {
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v |= static_cast<uint64_t>(static_cast<uint8_t>(in[pos + i])) << (8 * i);
  }
  return v;
}

template <typename Message>
absl::Status PutPart(std::string& out, const Message& part, size_t want_len) {
  std::string bytes;
  if (!part.SerializeToString(&bytes)) {
    return absl::InvalidArgumentError("Could not serialize message part.");
  }
  if (bytes.size() != want_len) {
    return absl::InvalidArgumentError(
        absl::StrCat("Message part has length ", bytes.size(), ", expected ",
                     want_len, "."));
  }
  PutU32(out, static_cast<uint32_t>(bytes.size()));
  out += bytes;
  return absl::OkStatus();
}

// Reads a length-prefixed part at `pos`, which must have exactly `want_len`
// bytes, and advances `pos`. The caller has verified the total frame length.
template <typename Message>
absl::Status GetPart(absl::string_view in, size_t& pos, size_t want_len,
                     Message& part) {
  if (in.size() - pos < 4 || GetU32(in, pos) != want_len) {
    return absl::InvalidArgumentError("Bad part length prefix.");
  }
  pos += 4;
  if (in.size() - pos < want_len) {
    return absl::InvalidArgumentError("Truncated frame.");
  }
  if (!part.ParseFromString(std::string(in.substr(pos, want_len)))) {
    return absl::InvalidArgumentError("Part is not a valid message.");
  }
  pos += want_len;
  return absl::OkStatus();
}

size_t RequestLenFor(const Parameters& p, const Layout& l) {
  size_t n = kRequestHeaderLen + 4 * static_cast<size_t>(p.db_cols);
  for (size_t x : l.ct_len) n += 4 + x;
  for (size_t x : l.gk_len) n += 4 + x;
  return n;
}

size_t ResponseLenFor(const Parameters& p, const Layout& l) {
  size_t n = kResponseHeaderLen +
             4 * l.num_shards * static_cast<size_t>(p.db_rows);
  for (size_t x : l.resp_len) n += 4 + x;
  return n;
}

}  // namespace

size_t RequestLen(const Parameters& params) {
  auto l = GetLayout(params);
  return l.ok() ? RequestLenFor(params, **l) : 0;
}

size_t ResponseLen(const Parameters& params) {
  auto l = GetLayout(params);
  return l.ok() ? ResponseLenFor(params, **l) : 0;
}

absl::StatusOr<std::string> EncodeRequest(const HintlessPirRequest& request,
                                          const Parameters& params,
                                          uint64_t db_version) {
  auto layout_ptr = GetLayout(params);
  if (!layout_ptr.ok()) return layout_ptr.status();
  const Layout* layout = layout_ptr->get();
  const auto& lwe = request.ct_query_vector();
  if (lwe.b_coeffs_size() != params.db_cols) {
    return absl::InvalidArgumentError("LWE query vector has wrong length.");
  }
  if (static_cast<size_t>(request.linpir_ct_bs_size()) != layout->ct_len.size() ||
      static_cast<size_t>(request.linpir_gk_bs_size()) != layout->gk_len.size()) {
    return absl::InvalidArgumentError("Wrong number of LinPIR parts.");
  }
  std::string out;
  const size_t total = RequestLenFor(params, *layout);
  out.reserve(total);
  out.append(kRequestMagic, 4);
  PutU32(out, kVersion);
  PutU64(out, db_version);
  for (uint32_t v : lwe.b_coeffs()) PutU32(out, v);
  for (size_t i = 0; i < layout->ct_len.size(); ++i) {
    if (auto st = PutPart(out, request.linpir_ct_bs(i), layout->ct_len[i]);
        !st.ok()) {
      return st;
    }
  }
  for (size_t i = 0; i < layout->gk_len.size(); ++i) {
    if (auto st = PutPart(out, request.linpir_gk_bs(i), layout->gk_len[i]);
        !st.ok()) {
      return st;
    }
  }
  if (out.size() != total) return absl::InternalError("Request length mismatch.");
  return out;
}

absl::StatusOr<std::pair<HintlessPirRequest, uint64_t>> DecodeRequest(
    absl::string_view frame, const Parameters& params) {
  auto layout_ptr = GetLayout(params);
  if (!layout_ptr.ok()) return layout_ptr.status();
  const Layout* layout = layout_ptr->get();
  if (frame.size() != RequestLenFor(params, *layout)) {
    return absl::InvalidArgumentError("Request has wrong length.");
  }
  if (std::memcmp(frame.data(), kRequestMagic, 4) != 0) {
    return absl::InvalidArgumentError("Bad request magic.");
  }
  if (GetU32(frame, 4) != kVersion) {
    return absl::InvalidArgumentError("Unsupported request version.");
  }
  const uint64_t db_version = GetU64(frame, 8);
  HintlessPirRequest request;
  size_t pos = kRequestHeaderLen;
  auto* lwe = request.mutable_ct_query_vector();
  lwe->mutable_b_coeffs()->Reserve(static_cast<int>(params.db_cols));
  for (int64_t i = 0; i < params.db_cols; ++i, pos += 4) {
    lwe->add_b_coeffs(GetU32(frame, pos));
  }
  for (size_t len : layout->ct_len) {
    if (auto st = GetPart(frame, pos, len, *request.add_linpir_ct_bs());
        !st.ok()) {
      return st;
    }
  }
  for (size_t len : layout->gk_len) {
    if (auto st = GetPart(frame, pos, len, *request.add_linpir_gk_bs());
        !st.ok()) {
      return st;
    }
  }
  if (pos != frame.size()) return absl::InternalError("Request parse mismatch.");
  if (auto st = ValidateRequest(request, *layout); !st.ok()) return st;
  return std::make_pair(std::move(request), db_version);
}

absl::StatusOr<std::string> EncodeResponse(const HintlessPirResponse& response,
                                           const Parameters& params) {
  auto layout_ptr = GetLayout(params);
  if (!layout_ptr.ok()) return layout_ptr.status();
  const Layout* layout = layout_ptr->get();
  if (static_cast<size_t>(response.ct_records_size()) != layout->num_shards ||
      static_cast<size_t>(response.linpir_responses_size()) !=
          layout->resp_len.size()) {
    return absl::InvalidArgumentError("Wrong number of response parts.");
  }
  std::string out;
  const size_t total = ResponseLenFor(params, *layout);
  out.reserve(total);
  out.append(kResponseMagic, 4);
  PutU32(out, kVersion);
  for (const auto& ct : response.ct_records()) {
    if (ct.b_coeffs_size() != params.db_rows) {
      return absl::InvalidArgumentError("LWE answer has wrong length.");
    }
    for (uint32_t v : ct.b_coeffs()) PutU32(out, v);
  }
  for (size_t i = 0; i < layout->resp_len.size(); ++i) {
    if (auto st = PutPart(out, response.linpir_responses(i), layout->resp_len[i]);
        !st.ok()) {
      return st;
    }
  }
  if (out.size() != total) return absl::InternalError("Response length mismatch.");
  return out;
}

absl::StatusOr<HintlessPirResponse> DecodeResponse(absl::string_view frame,
                                                   const Parameters& params) {
  auto layout_ptr = GetLayout(params);
  if (!layout_ptr.ok()) return layout_ptr.status();
  const Layout* layout = layout_ptr->get();
  if (frame.size() != ResponseLenFor(params, *layout)) {
    return absl::InvalidArgumentError("Response has wrong length.");
  }
  if (std::memcmp(frame.data(), kResponseMagic, 4) != 0) {
    return absl::InvalidArgumentError("Bad response magic.");
  }
  if (GetU32(frame, 4) != kVersion) {
    return absl::InvalidArgumentError("Unsupported response version.");
  }
  HintlessPirResponse response;
  size_t pos = kResponseHeaderLen;
  for (size_t s = 0; s < layout->num_shards; ++s) {
    auto* ct = response.add_ct_records();
    ct->mutable_b_coeffs()->Reserve(static_cast<int>(params.db_rows));
    for (int64_t i = 0; i < params.db_rows; ++i, pos += 4) {
      ct->add_b_coeffs(GetU32(frame, pos));
    }
  }
  for (size_t len : layout->resp_len) {
    if (auto st = GetPart(frame, pos, len, *response.add_linpir_responses());
        !st.ok()) {
      return st;
    }
  }
  if (pos != frame.size()) return absl::InternalError("Response parse mismatch.");
  if (auto st = ValidateResponse(response, *layout); !st.ok()) return st;
  return response;
}

}  // namespace bf::wire
