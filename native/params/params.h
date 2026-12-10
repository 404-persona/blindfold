#ifndef BLINDFOLD_PARAMS_PARAMS_H_
#define BLINDFOLD_PARAMS_PARAMS_H_

#include <cstdint>

#include "hintless_simplepir/parameters.h"
#include "linpir/parameters.h"

namespace bf {

// The HintlessPIR parameters shared by server and client: one-byte records
// (a single shard), ChaCha PRNG, LWE dimension 1400 over 2^32.
inline hintless_pir::hintless_simplepir::Parameters MakeParams(int64_t rows,
                                                               int64_t cols) {
  using hintless_pir::hintless_simplepir::Parameters;
  return Parameters{
      .db_rows = rows,
      .db_cols = cols,
      .db_record_bit_size = 8,
      .lwe_secret_dim = 1400,
      .lwe_modulus_bit_size = 32,
      .lwe_plaintext_bit_size = 8,
      .lwe_error_variance = 8,
      .linpir_params =
          hintless_pir::linpir::RlweParameters<Parameters::RlweInteger>{
              .log_n = 12,
              .qs = {35184371884033ULL, 35184371703809ULL},
              .ts = {2056193, 1990657},
              .gadget_log_bs = {16, 16},
              .error_variance = 8,
              .prng_type = rlwe::PRNG_TYPE_CHACHA,
              .rows_per_block = 1024,
          },
      .prng_type = rlwe::PRNG_TYPE_CHACHA,
  };
}

}  // namespace bf

#endif  // BLINDFOLD_PARAMS_PARAMS_H_
