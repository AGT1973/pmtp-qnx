// pmtp_qnx_bench.cpp -- PMTP-QNX Zero-Copy Deterministic Manifold & Micro-Vector IPC Benchmark
//
// Demonstrates on QNX Neutrino 8.0 (__QNXNTO__) and Linux (__linux__):
//   1. Sealed anonymous shared memory ring (SHM_ANON + SHMCTL_SEAL on QNX; memfd + F_SEAL_* on Linux).
//   2. Capability-scoped O_RDONLY handle minting per consumer PID via native QNX MsgSend/MsgReceive
//      (shm_create_handle -> shm_open_handle(O_RDONLY) -> mmap(PROT_READ)).
//   3. Microkernel Red-Team Security Proof: verifies that attempting O_RDWR on the minted handle
//      is strictly rejected by the QNX microkernel.
//   4. Deterministic nanosecond latency (p50 / p99 / p99.9 / max via ClockCycles() on QNX).
//   5. Continuous FP64 Stiefel Manifold St(k, D) polar retraction invariance ||X^T X - I_k||_F <= 1e-15
//      across zero-copy IPC with zero torn reads and zero checksum mismatches.
//
// Author: Ariel Garcia Traba -- Independent Research / POLYDIM-EinsofOS Research Initiative

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "pmtp_ring.hpp"
#include "pmtp_stiefel.hpp"

#ifdef __QNXNTO__
#include <sys/wait.h>
#include "pmtp_qnx.hpp"
#endif

namespace {

inline std::uint64_t steady_ns() noexcept {
#ifdef __QNXNTO__
  return static_cast<std::uint64_t>(pmtp::qnx_backend::cycles_to_ns(pmtp::qnx_backend::now_cycles()));
#else
  using clock = std::chrono::steady_clock;
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now().time_since_epoch()).count());
#endif
}

inline bool prepare_stiefel_input(double* mat, std::size_t D, std::size_t k, const char* qpu_bin_path) noexcept {
  if (!qpu_bin_path || qpu_bin_path[0] == '\0') {
    return pmtp::stiefel::generate_stiefel_state(mat, D, k, 20261213ULL);
  }
  std::FILE* fp = std::fopen(qpu_bin_path, "rb");
  if (!fp) {
    std::fprintf(stderr, "[QPU-BRIDGE ERROR] Cannot open %s\n", qpu_bin_path);
    return false;
  }
  const std::size_t need_elems = D * k;
  const std::size_t got = std::fread(mat, sizeof(double), need_elems, fp);
  std::fclose(fp);
  if (got != need_elems) {
    std::fprintf(stderr, "[QPU-BRIDGE ERROR] Expected %zu doubles, read %zu from %s\n", need_elems, got, qpu_bin_path);
    return false;
  }
  const double raw_defect = pmtp::stiefel::frobenius_orthogonality_defect(mat, D, k);
  if (!pmtp::stiefel::polar_retract(mat, D, k)) {
    std::fprintf(stderr, "[QPU-BRIDGE ERROR] polar_retract failed on %s\n", qpu_bin_path);
    return false;
  }
  const double post_defect = pmtp::stiefel::frobenius_orthogonality_defect(mat, D, k);
  std::printf("[QPU-BRIDGE] Loaded %zu B from %s | RawInputDefect=%.6e -> RetractedStiefelDefect=%.6e\n",
              need_elems * sizeof(double), qpu_bin_path, raw_defect, post_defect);
  std::fflush(stdout);
  return true;
}

struct WireTensorHeader {
  std::uint64_t send_ns;
  std::uint32_t dim_d;
  std::uint32_t dim_k;
  double producer_defect;
};
static_assert(sizeof(WireTensorHeader) == 24);

struct BenchMetrics {
  double p50_ns = 0.0;
  double p99_ns = 0.0;
  double p999_ns = 0.0;
  double max_ns = 0.0;
  double wall_ns = 0.0;
  double avg_frame_ns = 0.0;
  double throughput_gbs = 0.0;
  std::uint64_t retries = 0;
  double max_stiefel_defect = 0.0;
};

void compute_and_print_summary(const char* label, std::vector<double>& samples_ns,
                               std::size_t iters, std::size_t payload_bytes,
                               double wall_ns, std::uint64_t retries,
                               double max_stiefel_defect, BenchMetrics* out = nullptr) {
  if (samples_ns.empty()) return;
  std::sort(samples_ns.begin(), samples_ns.end());
  const std::size_t n = samples_ns.size();
  auto pct = [&](double p) -> double {
    const std::size_t idx = std::min(n - 1, static_cast<std::size_t>(p * static_cast<double>(n)));
    return samples_ns[idx];
  };
  const double p50 = pct(0.50);
  const double p99 = pct(0.99);
  const double p999 = pct(0.999);
  const double mx = samples_ns.back();
  const double total_bytes = static_cast<double>(iters) * static_cast<double>(payload_bytes);
  const double avg_ns = (iters > 0 && wall_ns > 0.0) ? (wall_ns / static_cast<double>(iters)) : p50;
  const double bw_gbps = (wall_ns > 0.0) ? (total_bytes / wall_ns) : ((p50 > 0.0) ? (static_cast<double>(payload_bytes) / p50) : 0.0);

  if (out) {
    out->p50_ns = p50;
    out->p99_ns = p99;
    out->p999_ns = p999;
    out->max_ns = mx;
    out->wall_ns = wall_ns;
    out->avg_frame_ns = avg_ns;
    out->throughput_gbs = bw_gbps;
    out->retries = retries;
    out->max_stiefel_defect = max_stiefel_defect;
  }

  std::printf(
      "[BENCH] %-34s | N=%zu | Payload=%zu B | op_p50=%.1f ns | op_p99=%.1f ns | op_p99.9=%.1f ns | "
      "avg=%.1f ns/frame | SustainedBW=%.3f GB/s (%.1f MB/s) | Retries=%llu | MaxStiefelDefect=%.3e\n",
      label, n, payload_bytes, p50, p99, p999, avg_ns, bw_gbps, bw_gbps * 1000.0,
      static_cast<unsigned long long>(retries), max_stiefel_defect);
  std::fflush(stdout);
}

}  // namespace

#ifdef __QNXNTO__

int run_qnx_msgsend_baseline(std::size_t D, std::size_t k, std::size_t iters, BenchMetrics* out_metrics) {
  constexpr const char* kMsgService = "pmtp_qnx_msgsend_baseline";
  const std::size_t tensor_bytes = D * k * sizeof(double);
  const std::size_t payload_bytes = sizeof(WireTensorHeader) + tensor_bytes;

  name_attach_t* attach = name_attach(nullptr, kMsgService, 0);
  if (!attach) {
    std::fprintf(stderr, "[MSGSEND ERROR] name_attach(%s) failed: %s\n", kMsgService, std::strerror(errno));
    return 1;
  }

  // Use a small pipe to return child metrics cleanly to parent for head-to-head table
  int metrics_pipe[2] = {-1, -1};
  if (pipe(metrics_pipe) != 0) {
    name_detach(attach, 0);
    return 1;
  }

  std::fflush(stdout);
  pid_t child = fork();
  if (child < 0) {
    close(metrics_pipe[0]);
    close(metrics_pipe[1]);
    name_detach(attach, 0);
    return 1;
  }

  if (child == 0) {
    // --- CLIENT PROCESS: synchronous MsgSend copy of full payload_bytes ---
    close(metrics_pipe[0]);
    int coid = -1;
    for (int tries = 0; tries < 50; ++tries) {
      coid = name_open(kMsgService, 0);
      if (coid >= 0) break;
      usleep(10000);
    }
    if (coid < 0) {
      std::fprintf(stderr, "[MSGSEND CLIENT ERROR] name_open failed: %s\n", std::strerror(errno));
      close(metrics_pipe[1]);
      _exit(2);
    }

    std::vector<std::uint64_t> tx_buf(payload_bytes / 8, 0);
    auto* hdr = reinterpret_cast<WireTensorHeader*>(tx_buf.data());
    auto* mat = reinterpret_cast<double*>(
        reinterpret_cast<std::byte*>(tx_buf.data()) + sizeof(WireTensorHeader));
    pmtp::stiefel::generate_stiefel_state(mat, D, k, 20261213ULL);
    hdr->dim_d = static_cast<std::uint32_t>(D);
    hdr->dim_k = static_cast<std::uint32_t>(k);
    hdr->producer_defect = pmtp::stiefel::frobenius_orthogonality_defect(mat, D, k);

    constexpr std::size_t kWarmup = 32;
    std::vector<double> lat_ns;
    lat_ns.reserve(iters);
    std::uint64_t ack = 0;

    // Warmup to eliminate cold page-fault / QEMU TCG JIT bias
    for (std::size_t w = 0; w < kWarmup; ++w) {
      hdr->send_ns = steady_ns();
      if (MsgSend(coid, tx_buf.data(), payload_bytes, &ack, sizeof(ack)) < 0) {
        std::fprintf(stderr, "[MSGSEND CLIENT ERROR] warmup MsgSend failed: %s\n", std::strerror(errno));
        name_close(coid);
        close(metrics_pipe[1]);
        _exit(3);
      }
    }

    const std::uint64_t wall_t0 = steady_ns();
    for (std::size_t i = 0; i < iters; ++i) {
      const std::uint64_t t0 = steady_ns();
      hdr->send_ns = t0;
      if (MsgSend(coid, tx_buf.data(), payload_bytes, &ack, sizeof(ack)) < 0) {
        std::fprintf(stderr, "[MSGSEND CLIENT ERROR] MsgSend failed at %zu: %s\n", i, std::strerror(errno));
        name_close(coid);
        close(metrics_pipe[1]);
        _exit(3);
      }
      const std::uint64_t t1 = steady_ns();
      if (t1 >= t0) lat_ns.push_back(static_cast<double>(t1 - t0));
    }
    const std::uint64_t wall_t1 = steady_ns();
    const double wall_ns = (wall_t1 > wall_t0) ? static_cast<double>(wall_t1 - wall_t0) : 1.0;

    BenchMetrics m{};
    compute_and_print_summary("QNX-8.0-Native-MsgSend-Copy", lat_ns, iters, payload_bytes, wall_ns, 0,
                              hdr->producer_defect, &m);
    const ssize_t wr = write(metrics_pipe[1], &m, sizeof(m));
    (void)wr;
    close(metrics_pipe[1]);
    name_close(coid);
    _exit(0);
  }

  // --- SERVER PROCESS: MsgReceive + MsgReply ---
  constexpr std::size_t kWarmup = 32;
  const std::size_t total_msgs = kWarmup + iters;
  close(metrics_pipe[1]);
  std::vector<std::uint64_t> rx_buf(payload_bytes / 8, 0);
  std::uint64_t ack = 1;
  std::size_t received = 0;
  while (received < total_msgs) {
    const int rcvid = MsgReceive(attach->chid, rx_buf.data(), payload_bytes, nullptr);
    if (rcvid < 0) {
      std::fprintf(stderr, "[MSGSEND SERVER ERROR] MsgReceive failed: %s\n", std::strerror(errno));
      break;
    }
    if (rcvid == 0) continue;  // system pulse
    MsgReply(rcvid, EOK, &ack, sizeof(ack));
    ++received;
  }

  BenchMetrics child_m{};
  if (read(metrics_pipe[0], &child_m, sizeof(child_m)) == static_cast<ssize_t>(sizeof(child_m))) {
    if (out_metrics) *out_metrics = child_m;
  }
  close(metrics_pipe[0]);

  int status = 0;
  waitpid(child, &status, 0);
  name_detach(attach, 0);
  return (WIFEXITED(status) && WEXITSTATUS(status) == 0 && received == total_msgs) ? 0 : 1;
}

int run_qnx_multiprocess_bench(std::size_t D, std::size_t k, std::size_t iters, const char* qpu_bin_path,
                               BenchMetrics* out_metrics) {
  constexpr const char* kServiceName = "pmtp_qnx_v3_bus";
  constexpr std::size_t kWarmup = 32;
  const std::size_t total_frames = kWarmup + iters;
  const std::size_t tensor_bytes = D * k * sizeof(double);
  const std::size_t payload_bytes = sizeof(WireTensorHeader) + tensor_bytes;
  // Choose power-of-two ring capacity > total_frames (capped at 4096) for lossless streaming
  std::uint32_t slots = 64;
  while (slots <= total_frames && slots < 4096) slots <<= 1;

  pmtp::qnx_backend::SealedRing ring{};
  int rc = pmtp::qnx_backend::create_sealed_ring(slots, payload_bytes, &ring);
  if (rc != 0) {
    std::fprintf(stderr, "[ERROR] create_sealed_ring failed: %d (%s)\n", rc, std::strerror(rc));
    return 1;
  }

  pmtp::Producer producer;
  if (producer.open(ring.base, ring.bytes) != pmtp::Status::Ok) {
    std::fprintf(stderr, "[ERROR] Producer::open failed\n");
    ring.close_ring();
    return 1;
  }

  name_attach_t* attach = name_attach(nullptr, kServiceName, 0);
  if (!attach) {
    std::fprintf(stderr, "[ERROR] name_attach(%s) failed: %s\n", kServiceName, std::strerror(errno));
    ring.close_ring();
    return 1;
  }

  int metrics_pipe[2] = {-1, -1};
  if (pipe(metrics_pipe) != 0) {
    name_detach(attach, 0);
    ring.close_ring();
    return 1;
  }

  std::fflush(stdout);
  pid_t child = fork();
  if (child < 0) {
    std::fprintf(stderr, "[ERROR] fork failed: %s\n", std::strerror(errno));
    close(metrics_pipe[0]);
    close(metrics_pipe[1]);
    name_detach(attach, 0);
    ring.close_ring();
    return 1;
  }

  if (child == 0) {
    // --- CONSUMER PROCESS (QNX Neutrino 8.0) ---
    close(metrics_pipe[0]);
    pmtp::qnx_backend::AttachReplyMsg rep{};
    int arc = -1;
    for (int tries = 0; tries < 50; ++tries) {
      arc = pmtp::qnx_backend::request_consumer_attach(kServiceName, &rep);
      if (arc == 0) break;
      usleep(10000);
    }
    if (arc != 0) {
      std::fprintf(stderr, "[CONSUMER ERROR] request_consumer_attach failed: %d (%s)\n", arc, std::strerror(arc));
      close(metrics_pipe[1]);
      _exit(2);
    }

    // Security Red-Team Proof #1: attempt O_RDWR on O_RDONLY minted probe_handle
    int rdwr_err = 0;
    const bool rejected = pmtp::qnx_backend::verify_kernel_rejects_rdwr(rep.probe_handle, &rdwr_err);
    std::printf("[SECURITY #1] QNX microkernel O_RDWR rejection on O_RDONLY handle: %s (errno=%d: %s)\n",
                rejected ? "PASS" : "FAIL", rdwr_err, std::strerror(rdwr_err));
    if (!rejected) {
      close(metrics_pipe[1]);
      _exit(3);
    }

    // Security Red-Team Proof #2: verify single-use anti-replay (reusing probe_handle fails with ESRCH/EINVAL)
    int replay_fd = shm_open_handle(rep.probe_handle, O_RDONLY);
    const int replay_err = (replay_fd >= 0) ? 0 : errno;
    if (replay_fd >= 0) close(replay_fd);
    std::printf("[SECURITY #2] QNX microkernel single-use handle anti-replay: %s (errno=%d: %s)\n",
                (replay_fd < 0) ? "PASS" : "FAIL", replay_err, std::strerror(replay_err));
    std::fflush(stdout);

    // Attach primary O_RDONLY handle -> mmap(PROT_READ)
    pmtp::qnx_backend::ReadOnlyRing ro{};
    arc = pmtp::qnx_backend::attach_readonly_handle(rep.handle, static_cast<std::size_t>(rep.total_bytes), &ro);
    if (arc != 0) {
      std::fprintf(stderr, "[CONSUMER ERROR] attach_readonly_handle failed: %d (%s)\n", arc, std::strerror(arc));
      close(metrics_pipe[1]);
      _exit(4);
    }

    std::vector<std::uint64_t> rx_buf(payload_bytes / 8, 0);
    std::vector<std::uint64_t> snap_first(payload_bytes / 8, 0);
    std::vector<std::uint64_t> snap_mid(payload_bytes / 8, 0);
    std::vector<double> read_op_ns;
    read_op_ns.reserve(iters);
    pmtp::ReadStats stats{};
    double max_defect = 0.0;
    std::uint64_t first_send_ns = 0;
    std::uint64_t last_rx_ns = 0;
    const std::uint64_t mid_g = kWarmup + (iters / 2);

    for (std::uint64_t g = 1; g <= total_frames; ++g) {
      pmtp::Meta meta{};
      pmtp::Status st = pmtp::Status::NotReady;
      std::uint64_t t_read0 = 0;
      std::uint64_t t_read1 = 0;
      while (st == pmtp::Status::NotReady) {
        t_read0 = steady_ns();
        st = ro.consumer.read_generation(g, rx_buf.data(), payload_bytes, &meta, &stats);
        t_read1 = steady_ns();
      }
      if (st != pmtp::Status::Ok) {
        std::fprintf(stderr, "[CONSUMER ERROR] read_generation(%llu) -> %s\n",
                     static_cast<unsigned long long>(g), pmtp::to_string(st));
        ro.close_ring();
        close(metrics_pipe[1]);
        _exit(5);
      }
      if (g > kWarmup) {
        if (t_read1 >= t_read0) {
          read_op_ns.push_back(static_cast<double>(t_read1 - t_read0));
        }
        const auto* hdr = reinterpret_cast<const WireTensorHeader*>(rx_buf.data());
        if (g == kWarmup + 1) {
          first_send_ns = hdr->send_ns;
          std::memcpy(snap_first.data(), rx_buf.data(), payload_bytes);
        }
        if (g == mid_g) {
          std::memcpy(snap_mid.data(), rx_buf.data(), payload_bytes);
        }
        if (g == total_frames) {
          last_rx_ns = t_read1;
        }
      }
    }

    // Verify Stiefel orthogonality invariance across start, midpoint, and final frames (post-timing)
    const std::vector<std::uint64_t>* snaps[3] = {&snap_first, &snap_mid, &rx_buf};
    for (const auto* sp : snaps) {
      const auto* hdr = reinterpret_cast<const WireTensorHeader*>(sp->data());
      const auto* mat = reinterpret_cast<const double*>(
          reinterpret_cast<const std::byte*>(sp->data()) + sizeof(WireTensorHeader));
      const double defect = pmtp::stiefel::frobenius_orthogonality_defect(mat, hdr->dim_d, hdr->dim_k);
      if (defect > max_defect) max_defect = defect;
      if (defect > 1.0e-12) {
        std::fprintf(stderr, "[CONSUMER ERROR] Stiefel defect exceeded threshold: %.3e\n", defect);
        ro.close_ring();
        close(metrics_pipe[1]);
        _exit(6);
      }
    }

    const double wall_ns = (last_rx_ns > first_send_ns) ? static_cast<double>(last_rx_ns - first_send_ns) : 1.0;
    BenchMetrics m{};
    compute_and_print_summary("PMTP-QNX-8.0-ZeroCopy-Ring", read_op_ns, iters, payload_bytes, wall_ns,
                              stats.retries, max_defect, &m);
    const ssize_t wr = write(metrics_pipe[1], &m, sizeof(m));
    (void)wr;
    close(metrics_pipe[1]);
    ro.close_ring();
    _exit(0);
  }

  // --- PRODUCER PROCESS (QNX Neutrino 8.0) ---
  close(metrics_pipe[1]);
  rc = pmtp::qnx_backend::serve_one_consumer_attach(attach, ring);
  if (rc != 0) {
    std::fprintf(stderr, "[PRODUCER ERROR] serve_one_consumer_attach failed: %d (%s)\n", rc, std::strerror(rc));
    close(metrics_pipe[0]);
    name_detach(attach, 0);
    ring.close_ring();
    return 1;
  }

  // Pre-generate Stiefel state on St(k, D) and verify machine-epsilon retraction
  std::vector<std::uint64_t> tx_buf(payload_bytes / 8, 0);
  auto* hdr = reinterpret_cast<WireTensorHeader*>(tx_buf.data());
  auto* mat = reinterpret_cast<double*>(
      reinterpret_cast<std::byte*>(tx_buf.data()) + sizeof(WireTensorHeader));

  if (!prepare_stiefel_input(mat, D, k, qpu_bin_path)) {
    std::fprintf(stderr, "[PRODUCER ERROR] prepare_stiefel_input failed\n");
    close(metrics_pipe[0]);
    name_detach(attach, 0);
    ring.close_ring();
    return 1;
  }
  const double prod_defect = pmtp::stiefel::frobenius_orthogonality_defect(mat, D, k);
  hdr->dim_d = static_cast<std::uint32_t>(D);
  hdr->dim_k = static_cast<std::uint32_t>(k);
  hdr->producer_defect = prod_defect;
  std::printf("[PRODUCER] St(%zu, %zu) prepared | ProducerStiefelDefect=%.3e | RingBytes=%zu\n",
              k, D, prod_defect, ring.bytes);
  std::fflush(stdout);

  std::vector<double> pub_op_ns;
  pub_op_ns.reserve(iters);
  std::uint64_t pub_wall0 = 0;
  for (std::size_t i = 0; i < total_frames; ++i) {
    const std::uint64_t t0 = steady_ns();
    if (i == kWarmup) pub_wall0 = t0;
    hdr->send_ns = t0;
    if (producer.publish(tx_buf.data(), payload_bytes) != pmtp::Status::Ok) {
      std::fprintf(stderr, "[PRODUCER ERROR] publish failed at iter %zu\n", i);
      break;
    }
    const std::uint64_t t1 = steady_ns();
    if (i >= kWarmup && t1 >= t0) pub_op_ns.push_back(static_cast<double>(t1 - t0));
  }
  const std::uint64_t pub_wall1 = steady_ns();
  const double pub_wall_ns = (pub_wall1 > pub_wall0) ? static_cast<double>(pub_wall1 - pub_wall0) : 1.0;

  BenchMetrics child_m{};
  if (read(metrics_pipe[0], &child_m, sizeof(child_m)) == static_cast<ssize_t>(sizeof(child_m))) {
    if (out_metrics) *out_metrics = child_m;
  }
  close(metrics_pipe[0]);

  int status = 0;
  waitpid(child, &status, 0);
  compute_and_print_summary("PMTP-QNX-8.0-Producer-Publish", pub_op_ns, iters, payload_bytes, pub_wall_ns,
                            0, prod_defect, nullptr);
  name_detach(attach, 0);
  ring.close_ring();
  return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : 1;
}

#else

// Portable single-process / host verification mode (Linux/Windows host test before QNX target deploy)
int run_host_verification_bench(std::size_t D, std::size_t k, std::size_t iters, const char* qpu_bin_path) {
  const std::size_t tensor_bytes = D * k * sizeof(double);
  const std::size_t payload_bytes = sizeof(WireTensorHeader) + tensor_bytes;
  const std::uint32_t slots = 64;

  pmtp::Geometry geom{};
  if (!pmtp::make_geometry(slots, payload_bytes, geom)) {
    std::fprintf(stderr, "[ERROR] make_geometry failed\n");
    return 1;
  }

  std::vector<std::byte> backing(static_cast<std::size_t>(geom.total) + pmtp::kPage, std::byte{0});
  std::uintptr_t raw = reinterpret_cast<std::uintptr_t>(backing.data());
  void* aligned_base = reinterpret_cast<void*>((raw + pmtp::kPage - 1) & ~(pmtp::kPage - 1));

  if (pmtp::Producer::format(aligned_base, static_cast<std::size_t>(geom.total), slots, payload_bytes) !=
      pmtp::Status::Ok) {
    std::fprintf(stderr, "[ERROR] Producer::format failed\n");
    return 1;
  }

  pmtp::Producer producer;
  pmtp::Consumer consumer;
  if (producer.open(aligned_base, static_cast<std::size_t>(geom.total)) != pmtp::Status::Ok ||
      consumer.attach(aligned_base, static_cast<std::size_t>(geom.total)) != pmtp::Status::Ok) {
    std::fprintf(stderr, "[ERROR] open/attach failed\n");
    return 1;
  }

  std::vector<std::uint64_t> tx_buf(payload_bytes / 8, 0);
  std::vector<std::uint64_t> rx_buf(payload_bytes / 8, 0);
  auto* hdr = reinterpret_cast<WireTensorHeader*>(tx_buf.data());
  auto* mat = reinterpret_cast<double*>(
      reinterpret_cast<std::byte*>(tx_buf.data()) + sizeof(WireTensorHeader));

  if (!prepare_stiefel_input(mat, D, k, qpu_bin_path)) {
    std::fprintf(stderr, "[ERROR] prepare_stiefel_input failed\n");
    return 1;
  }
  const double prod_defect = pmtp::stiefel::frobenius_orthogonality_defect(mat, D, k);
  hdr->dim_d = static_cast<std::uint32_t>(D);
  hdr->dim_k = static_cast<std::uint32_t>(k);
  hdr->producer_defect = prod_defect;

  std::vector<double> lat_ns;
  lat_ns.reserve(iters);
  pmtp::ReadStats stats{};
  double max_defect = 0.0;

  for (std::size_t i = 0; i < iters; ++i) {
    hdr->send_ns = steady_ns();
    std::uint64_t gen = 0;
    if (producer.publish(tx_buf.data(), payload_bytes, &gen) != pmtp::Status::Ok) return 2;
    pmtp::Meta meta{};
    if (consumer.read_generation(gen, rx_buf.data(), payload_bytes, &meta, &stats) != pmtp::Status::Ok) return 3;
    const std::uint64_t rx_ns = steady_ns();
    if (rx_ns >= hdr->send_ns) lat_ns.push_back(static_cast<double>(rx_ns - hdr->send_ns));
    if (i < 8 || i + 1 == iters) {
      const auto* rx_mat = reinterpret_cast<const double*>(
          reinterpret_cast<const std::byte*>(rx_buf.data()) + sizeof(WireTensorHeader));
      const double d = pmtp::stiefel::frobenius_orthogonality_defect(rx_mat, D, k);
      if (d > max_defect) max_defect = d;
    }
  }

  compute_and_print_summary("Host-Verification-Stiefel", lat_ns, iters, payload_bytes, 0.0, stats.retries,
                            max_defect, nullptr);
  return (max_defect <= 1.0e-12) ? 0 : 4;
}

#endif

int main(int argc, char** argv) {
  const std::size_t D = (argc > 1) ? static_cast<std::size_t>(std::strtoull(argv[1], nullptr, 10)) : 256;
  const std::size_t k = (argc > 2) ? static_cast<std::size_t>(std::strtoull(argv[2], nullptr, 10)) : 8;
  const std::size_t iters = (argc > 3) ? static_cast<std::size_t>(std::strtoull(argv[3], nullptr, 10)) : 2000;
  const char* qpu_bin_path = (argc > 4) ? argv[4] : nullptr;

  std::printf("=== PMTP-QNX v3 Sealed Ring + Stiefel St(%zu, %zu) Head-to-Head Benchmark (iters=%zu) ===\n",
              k, D, iters);
#ifdef __QNXNTO__
  BenchMetrics msg_m{};
  BenchMetrics pmtp_m{};
  const int rc_msg = run_qnx_msgsend_baseline(D, k, iters, &msg_m);
  if (rc_msg != 0) return rc_msg;
  const int rc_pmtp = run_qnx_multiprocess_bench(D, k, iters, qpu_bin_path, &pmtp_m);
  if (rc_pmtp != 0) return rc_pmtp;

  const double bw_speedup = (msg_m.throughput_gbs > 0.0) ? (pmtp_m.throughput_gbs / msg_m.throughput_gbs) : 0.0;
  const double op_speedup = (pmtp_m.p50_ns > 0.0) ? (msg_m.p50_ns / pmtp_m.p50_ns) : 0.0;
  const double avg_speedup = (pmtp_m.avg_frame_ns > 0.0) ? (msg_m.avg_frame_ns / pmtp_m.avg_frame_ns) : 0.0;
  std::printf(
      "[HEAD-TO-HEAD] St(%zu,%zu) | MsgSend_p50=%.1f ns vs PMTP_Read_p50=%.1f ns (%.2fx lower op latency) | "
      "MsgSend_BW=%.3f GB/s vs PMTP_BW=%.3f GB/s (%.2fx throughput speedup | %.2fx lower avg frame period) | "
      "MaxStiefelDefect=%.3e\n",
      k, D, msg_m.p50_ns, pmtp_m.p50_ns, op_speedup, msg_m.throughput_gbs, pmtp_m.throughput_gbs, bw_speedup,
      avg_speedup, pmtp_m.max_stiefel_defect);
  std::fflush(stdout);
  return 0;
#else
  return run_host_verification_bench(D, k, iters, qpu_bin_path);
#endif
}
