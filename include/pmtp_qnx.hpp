// pmtp_qnx.hpp -- Native QNX Neutrino 8.0 Backend for PMTP v3 Sealed Ring
//
// Uses QNX Neutrino microkernel security & deterministic IPC primitives:
//   1. SHM_ANON + shm_ctl(..., SHMCTL_ANON | SHMCTL_SEAL, 0, bytes):
//      Anonymous sealed shared memory object (zero filesystem namespace entry,
//      immutable backing & size, eliminates SIGBUS shrink attacks).
//   2. shm_create_handle(fd, consumer_pid, O_RDONLY, &handle, 0) +
//      shm_open_handle(handle, O_RDONLY):
//      Microkernel capability-scoped O_RDONLY handle minted specifically for
//      the authenticated consumer PID (even O_RDWR attempts fail with EACCES).
//   3. Native QNX Message Passing (name_attach / name_open / MsgSend / MsgReceive /
//      MsgReply): synchronous zero-broker handle & geometry handshake.
//   4. ClockCycles() / SYSPAGE_ENTRY(qtime)->cycles_per_sec:
//      Sub-microsecond deterministic latency telemetry.
//
// Author: Ariel Garcia Traba -- Independent Research / POLYDIM-EinsofOS Research Initiative
#pragma once

#include <cerrno>
#include <cstdint>
#include <cstring>

#include "pmtp_ring.hpp"

#ifdef __QNXNTO__

#include <fcntl.h>
#include <sys/dispatch.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/stat.h>
#include <sys/syspage.h>
#include <unistd.h>

namespace pmtp::qnx_backend {

inline constexpr std::uint16_t kMsgAttachReq = 0x504Du;  // "PM"

struct AttachRequestMsg {
  std::uint16_t type = kMsgAttachReq;
  std::uint16_t reserved = 0;
  std::uint32_t flags = 0;
};

struct AttachReplyMsg {
  std::int32_t status = 0;
  std::uint32_t slots = 0;
  std::uint64_t payload_bytes = 0;
  std::uint64_t total_bytes = 0;
  shm_handle_t handle = 0;        // primary O_RDONLY handle for mmap(PROT_READ)
  shm_handle_t probe_handle = 0;  // dedicated O_RDONLY handle for Red-Team O_RDWR + anti-replay proof
};

struct SealedRing {
  int fd = -1;
  void* base = nullptr;
  std::size_t bytes = 0;
  Geometry geom{};

  void close_ring() noexcept {
    if (base && base != MAP_FAILED) {
      munmap(base, bytes);
      base = nullptr;
    }
    if (fd >= 0) {
      close(fd);
      fd = -1;
    }
    bytes = 0;
  }
};

struct ReadOnlyRing {
  void* base = nullptr;
  std::size_t bytes = 0;
  Consumer consumer;

  void close_ring() noexcept {
    if (base && base != MAP_FAILED) {
      munmap(base, bytes);
      base = nullptr;
    }
    bytes = 0;
  }
};

// Monotonic hardware cycle counter converted to nanoseconds on QNX Neutrino 8.0
inline double cycles_to_ns(std::uint64_t delta_cycles) noexcept {
  const std::uint64_t cps = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
  return cps ? (static_cast<double>(delta_cycles) * 1.0e9 / static_cast<double>(cps)) : 0.0;
}

inline std::uint64_t now_cycles() noexcept { return ClockCycles(); }

// Mandatory order: create SHM_ANON -> allocate & SEAL via shm_ctl -> map RW -> format header.
// Note: on QNX Neutrino, SHMCTL_SEAL locks the backing object size & flags so no process can
// shrink or remap the object backing, preventing SIGBUS on consumers.
inline int create_sealed_ring(std::uint32_t slots, std::uint64_t payload, SealedRing* out) noexcept {
  if (!out) return EINVAL;
  Geometry g;
  if (!make_geometry(slots, payload, g)) return EINVAL;
  const std::size_t bytes = static_cast<std::size_t>(g.total);

  int fd = shm_open(SHM_ANON, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (fd < 0) return errno;

  if (shm_ctl(fd, SHMCTL_ANON | SHMCTL_SEAL, 0, bytes) != 0) {
    const int e = errno;
    close(fd);
    return e;
  }

  void* base = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (base == MAP_FAILED) {
    const int e = errno;
    close(fd);
    return e;
  }

  if (Producer::format(base, bytes, slots, payload) != Status::Ok) {
    munmap(base, bytes);
    close(fd);
    return EINVAL;
  }

  out->fd = fd;
  out->base = base;
  out->bytes = bytes;
  out->geom = g;
  return 0;
}

// Mint a single-use, PID-scoped, O_RDONLY shared memory handle for `consumer_pid`.
inline int mint_readonly_handle(const SealedRing& ring, pid_t consumer_pid, shm_handle_t* handle_out) noexcept {
  if (ring.fd < 0 || !handle_out) return EINVAL;
  if (shm_create_handle(ring.fd, consumer_pid, O_RDONLY, handle_out, 0) != 0) {
    return errno;
  }
  return 0;
}

// Consumer opens the minted O_RDONLY handle and maps PROT_READ (MMU-enforced immutability).
inline int attach_readonly_handle(shm_handle_t handle, std::size_t expected_bytes, ReadOnlyRing* out) noexcept {
  if (!out || expected_bytes < kPage) return EINVAL;

  int fd = shm_open_handle(handle, O_RDONLY);
  if (fd < 0) return errno;

  struct stat st {};
  if (fstat(fd, &st) != 0) {
    const int e = errno;
    close(fd);
    return e;
  }
  if (static_cast<std::size_t>(st.st_size) < expected_bytes) {
    close(fd);
    return EINVAL;
  }

  const std::size_t bytes = static_cast<std::size_t>(st.st_size);
  void* base = mmap(nullptr, bytes, PROT_READ, MAP_SHARED, fd, 0);
  const int map_err = errno;
  close(fd);  // mapping stays alive after fd close
  if (base == MAP_FAILED) return map_err;

  if (out->consumer.attach(base, bytes) != Status::Ok) {
    munmap(base, bytes);
    return EPROTO;
  }

  out->base = base;
  out->bytes = bytes;
  return 0;
}

// Security proof helper: verify that attempting to open the O_RDONLY handle as O_RDWR
// is strictly rejected by the QNX microkernel.
inline bool verify_kernel_rejects_rdwr(shm_handle_t handle, int* err_out = nullptr) noexcept {
  int bad_fd = shm_open_handle(handle, O_RDWR);
  if (bad_fd >= 0) {
    close(bad_fd);
    if (err_out) *err_out = 0;
    return false;
  }
  if (err_out) *err_out = errno;
  return true;
}

// Producer-side synchronous QNX IPC server: serves one consumer attach request on `attach_name`
// using name_attach + MsgReceive + shm_create_handle(client_pid, O_RDONLY) + MsgReply.
inline int serve_one_consumer_attach(name_attach_t* attach, const SealedRing& ring) noexcept {
  if (!attach) return EINVAL;
  AttachRequestMsg req{};
  struct _msg_info info {};
  for (;;) {
    const int rcvid = MsgReceive(attach->chid, &req, sizeof(req), &info);
    if (rcvid < 0) return errno;
    if (rcvid == 0) {
      // System pulse (e.g., disconnect); ignore and continue waiting for attach request
      continue;
    }
    AttachReplyMsg rep{};
    if (req.type != kMsgAttachReq) {
      rep.status = EINVAL;
      MsgReply(rcvid, EOK, &rep, sizeof(rep));
      continue;
    }
    shm_handle_t h = 0;
    shm_handle_t h_probe = 0;
    int rc = mint_readonly_handle(ring, info.pid, &h);
    if (rc == 0) {
      rc = mint_readonly_handle(ring, info.pid, &h_probe);
    }
    rep.status = rc;
    if (rc == 0) {
      rep.slots = ring.geom.slots;
      rep.payload_bytes = ring.geom.payload;
      rep.total_bytes = ring.geom.total;
      rep.handle = h;
      rep.probe_handle = h_probe;
    }
    MsgReply(rcvid, EOK, &rep, sizeof(rep));
    return rc;
  }
}

// Consumer-side synchronous QNX IPC client: connects to `attach_name`, receives its PID-scoped
// O_RDONLY shm_handle_t via MsgSend, and returns the reply (ready for attach_readonly_handle).
inline int request_consumer_attach(const char* attach_name, AttachReplyMsg* reply_out) noexcept {
  if (!attach_name || !reply_out) return EINVAL;
  const int coid = name_open(attach_name, 0);
  if (coid < 0) return errno;

  AttachRequestMsg req{};
  AttachReplyMsg rep{};
  const int rc = MsgSend(coid, &req, sizeof(req), &rep, sizeof(rep));
  const int send_err = errno;
  name_close(coid);
  if (rc < 0) return send_err;
  if (rep.status != 0) return rep.status;
  *reply_out = rep;
  return 0;
}

}  // namespace pmtp::qnx_backend

#endif  // __QNXNTO__
