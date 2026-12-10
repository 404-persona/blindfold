#ifndef BLINDFOLD_CAPI_BF_PIR_CLIENT_H_
#define BLINDFOLD_CAPI_BF_PIR_CLIENT_H_

/* C ABI for the Blindfold HintlessPIR client.
 *
 * All functions return 0 on success and a negative code on failure, and never
 * let a C++ exception escape. A bf_client is not thread-safe: calls on one
 * client must not overlap. With bf_client_query and bf_client_decode_column,
 * one query must be followed by its decode before the next query (the LinPIR
 * secret of the pending query is kept inside the client). With
 * bf_client_query_state and bf_client_decode_column_state the caller keeps
 * each query's secret state, so several queries can be pending at once.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BF_OK 0
#define BF_ERR_INVALID_ARG (-1)
#define BF_ERR_WRONG_LEN (-2)
#define BF_ERR_DECODE (-3)
#define BF_ERR_INTERNAL (-4)

typedef struct bf_client bf_client;

/* Creates a client for a rows x cols database of one-byte records.
 * `public_params` is the serialized HintlessPirServerPublicParams of the
 * server; the client keeps a copy and its SHA-256 fingerprint. May take a
 * second on first use for a given shape. */
int bf_client_new(int64_t rows, int64_t cols, const uint8_t* public_params,
                  size_t public_params_len, bf_client** out);

/* Accepts NULL. */
void bf_client_free(bf_client* c);

/* Exact frame lengths (0 for a NULL client). */
size_t bf_client_request_len(const bf_client* c);
size_t bf_client_response_len(const bf_client* c);

/* SHA-256 of the public_params given to bf_client_new. */
int bf_client_params_fingerprint(const bf_client* c, uint8_t out[32]);

/* Writes the request frame for database column `column` (row 0), so that the
 * response carries the whole column. out_len must equal request_len. */
int bf_client_query(bf_client* c, int64_t column, uint64_t db_version,
                    uint8_t* out, size_t out_len);

/* Decodes the response to the last query into exactly `rows` bytes (the
 * column). response_len must equal response_len(), out_len must equal rows. */
int bf_client_decode_column(bf_client* c, const uint8_t* response,
                            size_t response_len, uint8_t* out_rows,
                            size_t out_len);

/* Upper bound for the per-query state written by bf_client_query_state. */
#define BF_QUERY_STATE_MAX 128

/* Like bf_client_query, and also writes the query's secret state (column and
 * the LinPIR secret key seed) to `state_out` (capacity `state_cap`, at least
 * BF_QUERY_STATE_MAX) and its length to `*state_len`. The state decrypts the
 * response: keep it in memory only and wipe it after use. The client keeps
 * no copy (bf_client_decode_column cannot decode this query). */
int bf_client_query_state(bf_client* c, int64_t column, uint64_t db_version,
                          uint8_t* out, size_t out_len, uint8_t* state_out,
                          size_t state_cap, size_t* state_len);

/* Decodes a response with the state of the query it answers, independent of
 * any queries made since. Lengths as for bf_client_decode_column; a state
 * that does not fit this client is BF_ERR_INVALID_ARG. */
int bf_client_decode_column_state(bf_client* c, const uint8_t* state,
                                  size_t state_len, const uint8_t* response,
                                  size_t response_len, uint8_t* out_rows,
                                  size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* BLINDFOLD_CAPI_BF_PIR_CLIENT_H_ */
