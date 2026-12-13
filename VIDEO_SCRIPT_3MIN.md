# Demo Video Script (< 2:45) — PMTP-QNX for QNX Hackathon (Devpost)

**Target Length:** 2 minutes 30 seconds  
**Format:** Screen recording (terminal + architecture diagram + live QNX 8.0.0 execution)  
**Audio:** Clear narration (English or Spanish with English subtitles)

---

### [0:00 – 0:25] Hook & The Problem
- **Visual:** Show `README.md` Mermaid architecture diagram.
- **Narration:**
  > "Hi, I'm Ariel García Traba. In real-time robotics, ADAS, and edge AI on QNX Neutrino 8.0, moving high-dimensional tensors between isolated processes forces an ugly trade-off: copying every frame with `MsgSend` adds kernel overhead, while standard `O_RDWR` shared memory lets a buggy consumer corrupt the producer or crash the system with `SIGBUS`. Today I'll show you **PMTP-QNX** — a capability-scoped, MMU-sealed zero-copy IPC ring built natively for QNX Neutrino 8.0."

### [0:25 – 0:55] Architecture & QNX 8.0 Microkernel Security
- **Visual:** Open `include/pmtp_qnx.hpp` highlighting `SHM_ANON`, `SHMCTL_SEAL`, `shm_create_handle(..., info.pid, O_RDONLY)`, and `mmap(..., PROT_READ)`.
- **Narration:**
  > "PMTP-QNX uses three native QNX 8.0 primitives. First, `SHM_ANON` with `SHMCTL_SEAL` creates an anonymous ring with immutable size — zero `/dev/shm` exposure, zero `SIGBUS` shrink attacks. Second, during a one-time `name_attach` and `MsgReceive` handshake, the producer mints a single-use, PID-scoped `O_RDONLY` handle for the authenticated consumer. Third, the consumer maps the ring strictly `PROT_READ` and uses a lock-free optimistic seqlock with zero writes and zero syscalls on the hot path."

### [0:55 – 1:55] Live Compilation & Execution inside QNX Neutrino 8.0.0
- **Visual:** Split terminal:
  1. Show `make qnx_x86_64` and `make qnx_aarch64` compiling cleanly with QNX SDP 8.0 `qcc`.
  2. Run the live QNX Neutrino 8.0.0 QEMU benchmark (`uname -a`, `pidin info`, and all 3 tensor sizes: `16 KB`, `64 KB`, `128 KB`).
  3. Highlight the exact live terminal lines:
     - `[SECURITY #1] ... PASS (errno=13: Permission denied)`
     - `[SECURITY #2] ... PASS (errno=3: No such process)`
     - `[HEAD-TO-HEAD] St(8,256) | 15.54x lower op latency | 14.09x throughput speedup (1.067 GB/s)`
     - `[HEAD-TO-HEAD] St(16,512) | 1.93x lower op latency | 1.91x throughput speedup (1.117 GB/s)`
     - `[HEAD-TO-HEAD] St(16,1024) | 1.26x lower op latency | 1.26x throughput speedup (1.122 GB/s)`
     - `MaxStiefelDefect = 1.281e-16` to `4.927e-16`
- **Narration:**
  > "Here we cross-compile with QNX SDP 8.0 `qcc` for both `x86_64` and `aarch64le`, deploy into a live QNX Neutrino 8.0.0 microkernel, and run our head-to-head benchmark against native `MsgSend` copy. First, two live Red-Team security proofs pass: trying to escalate to `O_RDWR` is rejected by QNX with `errno 13 Permission denied`, and replaying the single-use handle fails with `errno 3 No such process`. Then look at the numbers: at 16 kilobytes, PMTP-QNX cuts operation latency by **15.54×** — from 205 microseconds down to 13.2 microseconds — and boosts sustained throughput by **14.09×** to **1.07 gigabytes per second**. Across 64 KB and 128 KB FP64 Stiefel tensors, it saturates the VM at **1.12 GB/s** with zero seqlock retries and machine-epsilon orthogonality defect (`1.3e-16`)."

### [1:55 – 2:30] Codelab & Wrap-Up
- **Visual:** Scroll briefly through `CODELAB.md` and the clean GitHub repository.
- **Narration:**
  > "Everything is open-source, self-contained in C++20, and includes a full 30-minute step-by-step **QNX 8.0 Codelab** so any developer can reproduce the build, the QEMU image, the microkernel security proofs, and the benchmarks on `x86_64` or Raspberry Pi 4 `aarch64le`. Thanks for watching!"
