#ifndef BLINDFOLD_WIRE_WIRE_H_
#define BLINDFOLD_WIRE_WIRE_H_

// Fixed-length wire format for HintlessPIR requests and responses.
//
// Every frame for a given `Parameters` has exactly the same length, whatever
// the queried index or database contents, so an observer of the transport
// learns nothing from sizes.
//
// Request  = "BFQ1" | u32 version(=1) | u64 db_version
//            | cols x u32 LE (LWE query vector, "b" part)
//            | per LinPIR ciphertext "b": u32 LE length | serialized protobuf
//            | per Galois key "b":        u32 LE length | serialized protobuf
// Response = "BFR1" | u32 version(=1)
//            | shards x rows x u32 LE (LWE answer vectors)
//            | per LinPIR response: u32 LE length | serialized protobuf
//
// Every length prefix must equal the length computed from `Parameters`.

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "hintless_simplepir/parameters.h"
#include "hintless_simplepir/serialization.pb.h"

namespace bf::wire {

using hintless_pir::HintlessPirRequest;
using hintless_pir::HintlessPirResponse;
using hintless_pir::hintless_simplepir::Parameters;

inline constexpr uint32_t kVersion = 1;

absl::StatusOr<std::string> EncodeRequest(const HintlessPirRequest& request,
                                          const Parameters& params,
                                          uint64_t db_version);
absl::StatusOr<std::pair<HintlessPirRequest, uint64_t>> DecodeRequest(
    absl::string_view frame, const Parameters& params);

absl::StatusOr<std::string> EncodeResponse(const HintlessPirResponse& response,
                                           const Parameters& params);
absl::StatusOr<HintlessPirResponse> DecodeResponse(absl::string_view frame,
                                                   const Parameters& params);

// Exact frame lengths, derived from `params` alone. The first call for a given
// parameter set builds a tiny throw-away instance (one two-row LinPIR block)
// to measure the serialized parts, in well under a second and 100 MB; results
// are cached. Returns 0 if `params` are invalid.
size_t RequestLen(const Parameters& params);
size_t ResponseLen(const Parameters& params);

}  // namespace bf::wire

#endif  // BLINDFOLD_WIRE_WIRE_H_
