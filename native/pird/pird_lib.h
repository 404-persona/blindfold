#ifndef BLINDFOLD_PIRD_PIRD_LIB_H_
#define BLINDFOLD_PIRD_PIRD_LIB_H_

// PIR worker library: loads a database plus header, answers fixed-length
// HintlessPIR frames, and serves them over a Unix socket.
//
// Socket protocol (all integers little endian):
//   request: [u32 len][frame]            (len must equal RequestLen)
//   reply:   [u32 status][u32 len][payload]
//   status 0 OK (payload = response frame), 1 wrong length, 2 parse error
//   (including db_version mismatch), 3 internal error (payload empty for
//   every status but 0).

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "hintless_simplepir/parameters.h"
#include "hintless_simplepir/server.h"

namespace bf::pird {

inline constexpr uint32_t kStatusOk = 0;
inline constexpr uint32_t kStatusWrongLength = 1;
inline constexpr uint32_t kStatusParseError = 2;
inline constexpr uint32_t kStatusInternal = 3;

// Maps the status returned by Pird::Answer to the wire status code:
// OK -> 0, OutOfRange (wrong length) -> 1, InvalidArgument (parse error,
// db_version mismatch) -> 2, anything else -> 3.
uint32_t WireStatus(const absl::Status& status);

// Generates fresh public parameters (PRNG seeds) for a rows x cols database
// and writes a header JSON with rows, cols, db_version (0), public_params_b64,
// request_len and response_len to `out_path` (atomically, via rename).
absl::Status GenHeader(int64_t rows, int64_t cols, const std::string& out_path);

class Pird {
 public:
  // Reads `header_path` (unknown fields are ignored), checks the size of
  // `db_path` (rows*cols bytes, row order) and the optional request_len /
  // response_len against the wire format, loads the database and
  // preprocesses with the seeds from the header.
  static absl::StatusOr<std::unique_ptr<Pird>> Load(
      const std::string& db_path, const std::string& header_path);

  // Answers one request frame with the response frame. Never throws.
  // Errors: OutOfRange (wrong frame length), InvalidArgument (undecodable or
  // other db_version), Internal.
  absl::StatusOr<std::string> Answer(absl::string_view frame) const;

  // Base64 of the serialized public params taken from the header.
  std::string PublicParamsB64() const { return public_params_b64_; }

  int64_t rows() const { return rows_; }
  int64_t cols() const { return cols_; }
  uint64_t db_version() const { return db_version_; }
  size_t request_len() const { return request_len_; }
  size_t response_len() const { return response_len_; }
  double load_seconds() const { return load_seconds_; }
  double preprocess_seconds() const { return preprocess_seconds_; }

 private:
  Pird() = default;

  int64_t rows_ = 0;
  int64_t cols_ = 0;
  uint64_t db_version_ = 0;
  size_t request_len_ = 0;
  size_t response_len_ = 0;
  double load_seconds_ = 0;
  double preprocess_seconds_ = 0;
  std::string public_params_b64_;
  hintless_pir::hintless_simplepir::Parameters params_;
  std::unique_ptr<hintless_pir::hintless_simplepir::Server> server_;
};

struct SocketOptions {
  std::string path;
  int max_concurrent_frames = 8;
  int max_connections = 64;
  // A connection that sends nothing for this long is closed.
  int idle_timeout_ms = 60000;
};

// Unix socket front end. Create() binds and listens (mode 0600); Run() serves
// until `stop` becomes true; the destructor removes the socket file.
class SocketServer {
 public:
  static absl::StatusOr<std::unique_ptr<SocketServer>> Create(
      const Pird* pird, const SocketOptions& options);
  ~SocketServer();
  SocketServer(const SocketServer&) = delete;
  SocketServer& operator=(const SocketServer&) = delete;

  // Blocks until `stop` is set, then waits for in-flight connections. Logs
  // frames per minute (counts only) to stderr.
  void Run(const std::atomic<bool>& stop);

 private:
  struct Impl;
  explicit SocketServer(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace bf::pird

#endif  // BLINDFOLD_PIRD_PIRD_LIB_H_
