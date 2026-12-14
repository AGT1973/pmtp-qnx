# Devpost Submission Draft — PMTP-QNX

## Project Title
**PMTP-QNX: Capability-Scoped, MMU-Sealed Zero-Copy Tensor IPC for QNX Neutrino 8.0**

## Tagline (Elevator Pitch — max 200 chars)
Lock-free, MMU-sealed zero-copy IPC for real-time AI tensors on QNX Neutrino 8.0 — up to 15.54× lower latency & 14.09× higher throughput than MsgSend, with live microkernel security proofs.

## Built With (Tags)
`qnx` · `qnx-neutrino-8` · `c++20` · `real-time` · `zero-copy` · `shared-memory` · `ipc` · `embedded-ai` · `microkernel-security` · `qemu`

---

## Inspiration
Real-time autonomous systems (robotics, ADAS, edge AI) running on **QNX Neutrino 8.0** face a fundamental tension: high-dimensional AI state tensors (`16 KB`–`128 KB+`) must move between isolated processes at deterministic microsecond latency, yet traditional IPC forces an ugly trade-off between **safety** (copying every frame through `MsgSend`) and **speed** (exposing `/dev/shm` `O_RDWR` rings that any consumer can corrupt or crash with `SIGBUS`).

We wanted to bring **PMTP (Phantom Memory Transfer Protocol)** — originally developed in our POLYDIM-EinsofOS research to transfer continuous FP64 Stiefel-manifold (`St(k, D)`) states without 1D serialization bottlenecks — natively to **QNX Neutrino 8.0**, using QNX's microkernel capabilities to get **both** zero-copy speed and MMU-enforced isolation.

## What It Does
**PMTP-QNX** is a header-only C++20 zero-copy transport + multi-process benchmark suite + developer Codelab built natively for **QNX Neutrino 8.0 (`x86_64` & `aarch64le`)**:
1. **Anonymous Sealed Ring (`SHM_ANON` + `SHMCTL_SEAL`):** Allocates a shared memory ring with no `/dev/shm` name and locks its size and backing permanently in the microkernel (preventing `SIGBUS` shrink attacks).
2. **PID-Scoped `O_RDONLY` Capability Handshake:** Uses native QNX `name_attach` / `MsgReceive` / `MsgReply` once during startup to authenticate the consumer PID (`_msg_info.pid`) and mint a **single-use, read-only** `shm_handle_t` via `shm_create_handle(..., O_RDONLY)`.
3. **Reader-Immutable Lock-Free Seqlock:** Consumers map the ring strictly `PROT_READ` and perform **zero writes and zero atomic RMW instructions** to shared memory, guaranteeing tear-free, checksum-verified frames with `0` syscalls on the hot path.
4. **Live Microkernel Red-Team Proofs:** On every run, the consumer actively attempts an `O_RDWR` privilege escalation (`PASS: errno=13 Permission denied`) and a handle replay attack (`PASS: errno=3 No such process`).
5. **End-to-End Geometric AI Integrity:** Generates and transmits FP64 Stiefel manifold states `St(k, D)` via order-4 polar retraction and verifies machine-epsilon orthogonality (`‖XᵀX − I_k‖_F ≤ 4.93e-16`) across isolated QNX processes.

## How We Built It
- **Core Transport (`include/pmtp_ring.hpp`):** Portable C++20 lock-free Seqlock ring with 64-byte cache-line alignment, POD page-aligned header, and 64-bit checksums.
- **Native QNX 8.0 Backend (`include/pmtp_qnx.hpp`):** Direct integration with `<sys/mman.h>`, `<sys/dispatch.h>`, `<sys/neutrino.h>`, `<sys/syspage.h>` (`SHM_ANON`, `SHMCTL_SEAL`, `shm_create_handle`, `shm_open_handle`, `name_attach`, `ClockCycles()`).
- **Geometric State Engine (`include/pmtp_stiefel.hpp`):** FP64 Stiefel manifold generator & Frobenius orthogonality verifier.
- **Cross-Compilation & Live Verification:** Compiled with QNX SDP 8.0 `qcc` for both `gcc_ntox86_64` and `gcc_ntoaarch64le`, booted in a live **QNX Neutrino 8.0.0** QEMU image (`mkqnximage`), and benchmarked head-to-head against native QNX `MsgSend`/`MsgReceive` copy across `16 KB`, `64 KB`, and `128 KB` payloads.
- **Developer Codelab (`CODELAB.md`):** Written as a 30-minute hands-on tutorial for QNX developers (also targeting the *Best Codelab or Tutorial* track).

## Challenges We Ran Into
1. **QNX 8.0 Single-Use Handle Consumption on Failure:** During live testing inside QNX Neutrino 8.0.0, we discovered that calling `shm_open_handle(handle, O_RDWR)` on an `O_RDONLY` handle not only fails with `EACCES (13)` as expected, **it also consumes the single-use handle**, causing a subsequent `O_RDONLY` open to fail with `ESRCH (3)`. We turned this real microkernel discovery into a two-part Red-Team security proof using a dedicated `probe_handle` alongside the primary `handle` and documented it in our Codelab!
2. **Benchmark Measurement Hygiene under QEMU TCG:** Our first benchmark run included `O(D·k²)` FP64 Frobenius verification inside the timed consumer loop and had no warmup, distorting sustained throughput on larger tensors. Adding a 32-frame warmup on both paths and moving post-transfer orthogonality verification outside the IPC timer exposed the true, clean scaling curve (`1.07–1.12 GB/s` sustained across all sizes).

## Accomplishments That We're Proud Of
- **Real, Verified Execution on QNX Neutrino 8.0.0 (`Exit Code 0`):** Zero mocks, zero simulations — compiled with `qcc` and executed inside a live QNX 8.0.0 microkernel.
- **Up to `15.54×` Lower Op Latency & `14.09×` Higher Throughput:** At `St(8, 256)` (`16,408 B`, `N=2000`), PMTP-QNX achieved `13.2 µs` `p50` (`1,066.6 MB/s`) vs. `205.2 µs` `p50` (`75.7 MB/s`) for native `MsgSend` copy; at `64 KB` and `128 KB`, PMTP-QNX sustained `1.12 GB/s` (`1.91×` and `1.26×` faster than `MsgSend`) with `0` seqlock retries.
- **100% Pass on Live Microkernel Security Proofs:** Confirmed `errno=13 (Permission denied)` on `O_RDWR` escalation and `errno=3 (No such process)` on handle replay, plus `MaxStiefelDefect ≤ 4.93e-16`.

## What We Learned
- QNX Neutrino 8.0's `SHM_ANON` + `SHMCTL_SEAL` + `shm_create_handle(pid, O_RDONLY)` combination is uniquely well-suited for safety-critical AI pipelines — it gives user-space zero-copy speed with microkernel capability security that is much harder to replicate cleanly on general-purpose OSes.
- Documenting subtle real-world kernel semantics (like single-use handle consumption on failed `O_RDWR` opens) saves QNX developers hours of debugging.

## What's Next
- Bare-metal benchmarks on **Raspberry Pi 4 (`aarch64le`)** and automotive SoCs using the already cross-compiled `pmtp_qnx_bench_aarch64` binary.
- Multi-consumer fan-out (1 producer → N isolated safety-rated subscribers sharing one sealed ring).
- **Direct ROS 2 / QNX sensor-fusion adapter** for LiDAR + latent world-model tensors.

## Update (Verified Live IBM Quantum → QNX 8.0 Bridge)
- **Repository:** https://github.com/AGT1973/pmtp-qnx
- **Live IBM Quantum (`ibm_fez`, 156Q Heron) → QNX 8.0 Stiefel Bridge:** Measured an 8-qubit GHZ circuit (`job_id: dcg2a58m0k8s738oiu1g`, `2048` shots, `GHZ_Z = 0.8745`, `X_even_parity = 0.8745`), ingested the `16,384 B` raw `D=256` QPU tensor (`docs/ibm_fez_st8_256.bin`) directly inside QNX Neutrino 8.0, retracted `RawInputDefect = 1.516892e+02` → `3.189114e-16`, and transferred it over the `SHM_ANON + SHMCTL_SEAL + O_RDONLY` ring at `13.45 µs` `p50` (**`15.40×`** lower op latency and **`13.54×`** higher throughput than `MsgSend`, `Retries = 0`, `MaxStiefelDefect = 3.189e-16`, `QNX_QPU_BRIDGE_EXIT_CODE = 0`; raw log in `docs/qnx8_ibm_fez_bridge_run.txt`).
