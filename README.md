# PMTP-QNX: Capability-Scoped, MMU-Sealed Zero-Copy IPC for Real-Time AI on QNX Neutrino 8.0

**Deterministic, lock-free, zero-copy tensor and Stiefel-manifold state transfer across isolated QNX Neutrino 8.0 processes — enforced by the microkernel's MMU (`SHM_ANON` + `SHMCTL_SEAL` + PID-scoped `O_RDONLY` handles) with zero syscalls on the hot path.**

> **Target Track:** QNX Global Hackathon 2026 (Devpost) — *Low-Level Software* + *Best Use of QNX-Specific Technologies* + *Best Codelab / Tutorial* (see [CODELAB.md](CODELAB.md))  
> **GitHub Repository:** https://github.com/AGT1973/pmtp-qnx  
> **Demo Video (2:46, 1080p):** https://youtu.be/9hSJeTr-nek  
> **Devpost Submission:** https://devpost.com/software/pmtp-qnx-capability-scoped-zero-copy-tensor-ipc-for-qnx-8-0  
> **Raw QNX 8.0 Live Run Log:** [docs/qnx8_live_bench.txt](docs/qnx8_live_bench.txt)  
> **Author:** Ariel García Traba — *Independent Research / POLYDIM-EinsofOS Research Initiative*  
> **Targets Compiled & Verified:** `x86_64` (live QNX Neutrino 8.0.0 execution) & `aarch64le` (cross-compiled with QNX SDP 8.0 `qcc`)

---

## Why PMTP-QNX?

In safety-critical robotics, ADAS, and embedded AI systems running on **QNX Neutrino 8.0**, autonomous modules (perception, latent world models, geometric controllers, planning agents) must exchange high-dimensional FP64/FP32 tensors (`16 KB`–`128 KB+`) at deterministic sub-millisecond cadence while maintaining **strict process isolation**.

Traditional approaches hit a wall:
- **1D serialization (JSON/Protobuf/text)** destroys throughput and introduces non-deterministic heap allocations.
- **Standard `MsgSend`/`MsgReceive` copies** cross the microkernel boundary on every frame, incurring context-switch and copy overhead as tensor cadence scales.
- **Naive POSIX `shm_open` (`O_RDWR`)** exposes a global `/dev/shm` name and lets a buggy or compromised consumer corrupt the producer's ring buffer or trigger `SIGBUS` via `ftruncate()`.

**PMTP-QNX (Phantom Memory Transfer Protocol for QNX 8.0)** combines QNX's native microkernel security primitives with a **Reader-Immutable Sealed Seqlock Ring** and **continuous FP64 Stiefel Manifold (`St(k, D)`) state verification**:

```mermaid
flowchart LR
    P["Producer Process\n(QNX Neutrino 8.0)\nPROT_READ | PROT_WRITE"]
    SHM["Anonymous Sealed SHM Ring\nSHM_ANON + SHMCTL_SEAL\n(Immutable Size & Backing)"]
    IPC["QNX Native Handshake (1x)\nname_attach / MsgReceive\nshm_create_handle(pid, O_RDONLY)"]
    C["Consumer Process\n(QNX Neutrino 8.0)\nPROT_READ Only (MMU Enforced)"]

    P -- "1. Format & Seal Ring" --> SHM
    C -- "2. MsgSend Attach Request" --> IPC
    IPC -- "3. Single-Use PID-Scoped\nO_RDONLY shm_handle_t" --> C
    P -- "4. Lock-Free Seqlock Publish\n(0 Syscalls, Checksummed)" --> SHM
    SHM -- "5. Atomic Load + Seqlock Verify\n(0 Writes, 0 Syscalls)" --> C
```

---

## Verified Live Results on QNX Neutrino 8.0.0

All results below were compiled with **QNX SDP 8.0 (`qcc -Vgcc_ntox86_64 -std=gnu++20 -O3`)** and executed inside a live **QNX Neutrino 8.0.0 (`x86pc x86_64`, 2 vCPU, QEMU TCG)** microkernel image generated via `mkqnximage`, using hardware `ClockCycles()` / `SYSPAGE_ENTRY(qtime)->cycles_per_sec` telemetry (`Exit Code 0`):

### 1. Head-to-Head Benchmark: PMTP-QNX Zero-Copy Ring vs. Native QNX `MsgSend` Copy

*(32-frame warmup on both paths; Stiefel orthogonality invariance verified post-timing on start, midpoint, and final frames; `SeqlockRetries = 0`, `0` torn reads, `0` checksum mismatches across all runs.)*

| Stiefel State `St(k, D)` | Payload | `MsgSend` `p50` | **PMTP-QNX** `p50` | Op Latency Speedup | `MsgSend` Sustained BW | **PMTP-QNX** Sustained BW | Throughput Speedup | Max Stiefel Defect `‖XᵀX − I‖_F` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `St(8, 256)` (`N=2000`) | `16,408 B` | `205.2 µs` | **`13.2 µs`** | **`15.54×`** | `75.7 MB/s` | **`1,066.6 MB/s` (`1.067 GB/s`)** | **`14.09×`** | `1.281e-16` |
| `St(16, 512)` (`N=1000`) | `65,560 B` | `106.4 µs` | **`55.2 µs`** | **`1.93×`** | `585.1 MB/s` | **`1,116.8 MB/s` (`1.117 GB/s`)** | **`1.91×`** | `4.927e-16` |
| `St(16, 1024)` (`N=500`) | `131,096 B` | `139.1 µs` | **`110.3 µs`** | **`1.26×`** | `891.4 MB/s` | **`1,122.1 MB/s` (`1.122 GB/s`)** | **`1.26×`** | `1.328e-16` |

> **Honest Engineering Note:** Under QEMU TCG software emulation, user-space memory bandwidth saturates near `~1.12–1.15 GB/s`, which PMTP-QNX reaches immediately even at `16 KB` payloads (`14.09×` faster than `MsgSend` copy). On bare-metal QNX 8.0 (`x86_64` or Raspberry Pi 4 `aarch64le`), PMTP-QNX scales directly with L2/L3/DRAM bandwidth without microkernel transitions on the hot path.

### 2. Microkernel Red-Team Security Proofs (Executed Live on Every Run)

Every benchmark run executes two active adversarial proofs against the QNX Neutrino 8.0 microkernel:

| Red-Team Test | Attack Simulated | Observed QNX 8.0 Microkernel Response | Result |
|---|---|---|---|
| `[SECURITY #1]` Privilege Escalation | Consumer calls `shm_open_handle(handle, O_RDWR)` on a producer-minted `O_RDONLY` handle | Rejected by kernel: `errno=13 (Permission denied)` | **PASS** |
| `[SECURITY #2]` Handle Replay Attack | Consumer attempts to reuse an already-consumed single-use `shm_handle_t` | Rejected by kernel: `errno=3 (No such process)` | **PASS** |

### 3. Live IBM Quantum (`ibm_fez` 156Q Heron) → QNX 8.0 Bridge Verification

An 8-qubit GHZ state (`2^8 = 256` basis states = `D = 256` in `St(8, 256)`) was measured on real **IBM Quantum `ibm_fez` (156Q Heron)** hardware (`job_id: dcg2a58m0k8s738oiu1g`, `2048` shots, `GHZ_Z(0^8+1^8) = 0.8745`, `X_even_parity = 0.8745`), exported to [docs/ibm_fez_st8_256.bin](docs/ibm_fez_st8_256.bin) ([metadata](docs/ibm_fez_qpu_st8_256.json)), and ingested live inside QNX Neutrino 8.0 (`pmtp_qnx_bench_x86_64 256 8 2000 /tmp/ibm_fez_st8_256.bin`, raw log: [docs/qnx8_ibm_fez_bridge_run.txt](docs/qnx8_ibm_fez_bridge_run.txt)):

- **QNX-Side Polar Retraction (`Neumaier + DGKS + Newton-Schulz`):** `RawInputDefect = 1.516892e+02` → `RetractedStiefelDefect = 3.189114e-16`
- **QNX 8.0 Sealed Ring IPC (`N=2000`, `16,408 B`):** `PMTP_Read_p50 = 13.45 µs` vs. `MsgSend_p50 = 207.07 µs` (**`15.40×`** lower op latency, **`13.54×`** throughput speedup, `Retries = 0`, `MaxStiefelDefect = 3.189e-16`, `QNX_QPU_BRIDGE_EXIT_CODE = 0`)
- **Microkernel Red-Team Proofs:** `O_RDWR` escalation rejected (`errno=13: Permission denied`), handle replay rejected (`errno=3: No such process`).

---

## Repository Structure

```text
.
├── include/
│   ├── pmtp_ring.hpp      # Portable C++20 lock-free Seqlock Sealed Ring (zero reader writes)
│   ├── pmtp_qnx.hpp       # Native QNX Neutrino 8.0 backend (SHM_ANON, SHMCTL_SEAL, shm_create_handle, MsgSend/Receive, ClockCycles)
│   └── pmtp_stiefel.hpp   # FP64 Stiefel Manifold St(k, D) order-4 polar retraction & Frobenius defect verifier
├── src/
│   └── pmtp_qnx_bench.cpp # Multi-process QNX 8.0 head-to-head benchmark + Red-Team security proofs
├── Makefile               # Build rules for qnx_x86_64, qnx_aarch64, and host verification
├── CODELAB.md             # Step-by-step tutorial for QNX 8.0 developers (Best Codelab track)
├── DEVPOST_SUBMISSION.md  # Complete Devpost submission text
└── VIDEO_SCRIPT_3MIN.md   # <3-minute live demo script
```

---

## Quick Start (Build & Run on QNX SDP 8.0)

### 1. Source QNX SDP 8.0 Environment
```bash
# Linux/macOS host
source ~/qnx800/qnxsdp-env.sh

# Windows host (cmd)
call C:\qnx800\qnxsdp-env.bat
```

### 2. Cross-Compile for QNX Neutrino 8.0 (`x86_64` and `aarch64le` / Raspberry Pi 4)
```bash
# Build for QNX x86_64 (QEMU / x86 target)
make qnx_x86_64

# Build for QNX aarch64le (Raspberry Pi 4 / ARM64 target)
make qnx_aarch64
```

### 3. Deploy & Run on QNX Neutrino 8.0 Target
```bash
scp build/pmtp_qnx_bench_x86_64 root@<QNX_TARGET_IP>:/tmp/
ssh root@<QNX_TARGET_IP> "/tmp/pmtp_qnx_bench_x86_64 256 8 2000 && /tmp/pmtp_qnx_bench_x86_64 512 16 1000 && /tmp/pmtp_qnx_bench_x86_64 1024 16 500"
```

*(For a complete walkthrough including building a bootable QNX 8.0 QEMU image with `mkqnximage` and running the benchmark from scratch, follow [CODELAB.md](CODELAB.md).)*

---

## License

MIT License — Open-source reference implementation for the QNX Neutrino 8.0 developer community.
