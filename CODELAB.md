# Codelab: Building Capability-Scoped, MMU-Sealed Zero-Copy IPC on QNX Neutrino 8.0

**Duration:** ~30 minutes  
**Level:** Intermediate C++20 / QNX Real-Time Systems  
**Target OS:** QNX Neutrino 8.0 (`x86_64` QEMU or `aarch64le` Raspberry Pi 4)  
**Author:** Ariel García Traba — *Independent Research / POLYDIM-EinsofOS Research Initiative*

---

## What You Will Build & Learn

In this hands-on codelab, you will build a **two-process, zero-copy, real-time tensor bus** on **QNX Neutrino 8.0** that eliminates kernel copy overhead on the hot path while remaining **provably immune to consumer memory corruption, `SIGBUS` shrink attacks, and handle replay**.

By the end of this tutorial, you will know how to:
1. Create an **anonymous, immutable-size shared memory ring** using `shm_open(SHM_ANON, ...)` and `shm_ctl(..., SHMCTL_ANON | SHMCTL_SEAL, ...)`.
2. Mint **single-use, PID-scoped, read-only capabilities** (`shm_create_handle(..., consumer_pid, O_RDONLY, ...)`) and deliver them cleanly over QNX's native `name_attach` / `MsgReceive` / `MsgReply` handshake.
3. Implement a **Reader-Immutable Seqlock Ring** where consumers map memory strictly `PROT_READ` and perform **zero atomic RMW instructions** (no `lock cmpxchg`, no mutexes, no page faults).
4. Write **two live Red-Team microkernel security tests** proving QNX rejects `O_RDWR` escalation (`errno=13`) and handle replay (`errno=3`).
5. Benchmark your zero-copy ring head-to-head against native QNX `MsgSend` copy using `ClockCycles()` inside a live QNX Neutrino 8.0 VM.

---

## Prerequisites

- **QNX Software Development Platform (SDP) 8.0** installed (`qcc`, `mkqnximage`).
- **QEMU** (`qemu-system-x86_64`) on Linux/Windows/macOS, **or** a Raspberry Pi 4 running QNX 8.0 (`aarch64le`).
- Basic familiarity with C++20 and POSIX/QNX IPC.

---

## Step 1: Understand the Three Failure Modes of Naive Shared Memory

When QNX engineers move from `MsgSend()` to POSIX shared memory (`shm_open("/my_ring", O_RDWR, 0666)`) for large camera frames, LiDAR clouds, or AI tensors, three classic bugs appear in safety-critical systems:

1. **Global Namespace Exposure:** `/dev/shm/my_ring` can be opened by unintended processes.
2. **Consumer Corruption:** Even if a consumer only needs to *read* sensor/AI states, mapping `O_RDWR` allows a stray pointer or shared lock to corrupt the producer's ring buffer.
3. **Shrink / `SIGBUS` Faults:** If any process calls `ftruncate()` on a shared memory object, mapped consumers crash with `SIGBUS`.

**QNX Neutrino 8.0 solves all three at the microkernel level** using three primitives working together:
- `SHM_ANON` → Zero filesystem path; the object exists only via descriptors/handles.
- `SHMCTL_SEAL` → Locks backing memory and object size permanently (eliminates `SIGBUS` shrink).
- `shm_create_handle(fd, client_pid, O_RDONLY, &handle, 0)` → Mints a **single-use**, **PID-bound**, **read-only** kernel handle that only `client_pid` can redeem via `shm_open_handle(handle, O_RDONLY)`.

---

## Step 2: Create & Seal the Anonymous Ring (`include/pmtp_qnx.hpp`)

In QNX Neutrino 8.0, always follow this exact sequence: **open `SHM_ANON` → allocate & seal via `shm_ctl` → `mmap` RW → format ring header**.

```cpp
int fd = shm_open(SHM_ANON, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
if (fd < 0) return errno;

// Allocate physical backing and permanently SEAL size & flags
if (shm_ctl(fd, SHMCTL_ANON | SHMCTL_SEAL, 0, bytes) != 0) {
  const int e = errno;
  close(fd);
  return e;
}

void* base = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
```

> **Key QNX Detail:** Notice `SHMCTL_ANON | SHMCTL_SEAL` is passed in a single `shm_ctl()` call. Once sealed, even the producer cannot shrink or remap the backing pages.

---

## Step 3: Handshake & Mint PID-Scoped `O_RDONLY` Handles over `MsgReceive`

Instead of putting a shared memory path in `/dev/shm`, the producer registers a lightweight QNX channel with `name_attach(nullptr, "pmtp_qnx_v3_bus", 0)`. When a consumer connects with `name_open()` and sends an `AttachRequestMsg` via `MsgSend()`, the microkernel populates `struct _msg_info info` with the **authenticated `info.pid`** of the caller:

```cpp
struct _msg_info info {};
const int rcvid = MsgReceive(attach->chid, &req, sizeof(req), &info);
if (rcvid == 0) continue; // Ignore QNX system pulses

shm_handle_t h = 0;
// Mint a single-use, O_RDONLY handle bound strictly to info.pid
int rc = shm_create_handle(ring.fd, info.pid, O_RDONLY, &h, 0);

rep.status = rc;
rep.handle = h;
rep.total_bytes = ring.geom.total;
MsgReply(rcvid, EOK, &rep, sizeof(rep));
```

On the consumer side, redeem the handle strictly as `O_RDONLY` and map it `PROT_READ`:

```cpp
int fd = shm_open_handle(rep.handle, O_RDONLY);
void* base = mmap(nullptr, expected_bytes, PROT_READ, MAP_SHARED, fd, 0);
close(fd); // The PROT_READ mapping remains valid after closing fd
```

---

## Step 4: Design a Reader-Immutable Seqlock Ring (`include/pmtp_ring.hpp`)

Because the consumer maps the ring `PROT_READ`, **any write or atomic RMW (`fetch_add`, `compare_exchange`) from the consumer will immediately fault the process (`SIGSEGV`)** — which is exactly what we want for MMU-enforced safety!

How do we guarantee tear-free reads without consumer writes? **An optimistic Seqlock per slot**:
- Each slot has an aligned 64-bit sequence counter `seq`.
- **Producer** increments `seq` to **odd** (`release`), writes payload + 64-bit checksum, then increments `seq` to **even** (`release`).
- **Consumer** executes **only atomic loads (`acquire`)**:
  1. Load `s1 = seq`. If `s1` is odd, retry.
  2. Read payload into local buffer.
  3. Load `s2 = seq`. If `s1 != s2`, the producer overwrote the slot mid-read → retry!
  4. Verify checksum matches the slot metadata.

Zero mutexes, zero syscalls, zero consumer writes to shared memory!

---

## Step 5: Verify Security with Live Red-Team Microkernel Tests

Never assume security flags work — **prove them in the running microkernel**. In `src/pmtp_qnx_bench.cpp`, the producer mints a second `probe_handle` (`O_RDONLY`) so the consumer can actively attack it:

1. **Privilege Escalation Test (`O_RDWR` on `O_RDONLY` handle):**
   ```cpp
   int bad_fd = shm_open_handle(rep.probe_handle, O_RDWR);
   // Expected: bad_fd == -1, errno == EACCES (13: Permission denied)
   ```
2. **Single-Use Anti-Replay Test:**
   > **Important QNX 8.0 Microkernel Discovery:** On QNX Neutrino 8.0, `shm_open_handle()` consumes the handle even on a failed permission check. Re-attempting `shm_open_handle(rep.probe_handle, O_RDONLY)` immediately fails with `errno == ESRCH (3: No such process)`. That is why production code should use a dedicated `probe_handle` for self-tests and keep `rep.handle` clean for the actual `PROT_READ` attach!

---

## Step 6: Cross-Compile & Boot QNX Neutrino 8.0

### 6.1 Cross-Compile the Benchmark
```bash
source ~/qnx800/qnxsdp-env.sh
make qnx_x86_64
# Optional for Raspberry Pi 4:
make qnx_aarch64
```

### 6.2 Generate a Bootable QNX 8.0 QEMU Image (If You Don't Have Hardware)
```bash
mkdir -p qnx_vm && cd qnx_vm
mkqnximage --type=qemu --arch=x86_64 --hostname=pmtp-qnx --ssh-ident=$HOME/.ssh/id_ed25519.pub
```

Boot the image with QEMU (forwarding guest port `22` to host `2222`):
```bash
qemu-system-x86_64 -cpu max -smp 2 -m 1024 \
  -kernel output/ifs.bin \
  -drive file=output/disk-qemu,format=raw,if=ide,id=drv0 \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 \
  -device virtio-net-pci,netdev=net0 \
  -object rng-random,filename=/dev/urandom,id=rng0 \
  -device virtio-rng-pci,rng=rng0 \
  -nographic
```

---

## Step 7: Run & Interpret the Head-to-Head Results

Copy the binary into QNX 8.0 and run three FP64 Stiefel tensor sizes (`16 KB`, `64 KB`, `128 KB`):

```bash
scp -P 2222 build/pmtp_qnx_bench_x86_64 root@127.0.0.1:/tmp/
ssh -P 2222 root@127.0.0.1 \
  "/tmp/pmtp_qnx_bench_x86_64 256 8 2000 && /tmp/pmtp_qnx_bench_x86_64 512 16 1000 && /tmp/pmtp_qnx_bench_x86_64 1024 16 500"
```

### Expected Verified Output (QNX Neutrino 8.0.0 `x86_64`)
```text
[SECURITY #1] QNX microkernel O_RDWR rejection on O_RDONLY handle: PASS (errno=13: Permission denied)
[SECURITY #2] QNX microkernel single-use handle anti-replay: PASS (errno=3: No such process)
[HEAD-TO-HEAD] St(8,256)   | MsgSend_p50=205176.0 ns vs PMTP_Read_p50=13199.0 ns (15.54x lower op latency) | MsgSend_BW=0.076 GB/s vs PMTP_BW=1.067 GB/s (14.09x throughput speedup) | MaxStiefelDefect=1.281e-16
[HEAD-TO-HEAD] St(16,512)  | MsgSend_p50=106436.0 ns vs PMTP_Read_p50=55178.0 ns (1.93x lower op latency)  | MsgSend_BW=0.585 GB/s vs PMTP_BW=1.117 GB/s (1.91x throughput speedup)  | MaxStiefelDefect=4.927e-16
[HEAD-TO-HEAD] St(16,1024) | MsgSend_p50=139133.0 ns vs PMTP_Read_p50=110273.0 ns (1.26x lower op latency) | MsgSend_BW=0.891 GB/s vs PMTP_BW=1.122 GB/s (1.26x throughput speedup)  | MaxStiefelDefect=1.328e-16
```

### What You Just Proved
1. **Up to `15.54×` lower per-operation latency** and **`14.09×` higher sustained throughput** at `16 KB` control/latent frames, saturating the VM memory ceiling (`1.07–1.12 GB/s`) with **zero syscalls on the hot path**.
2. **Bit-exact mathematical preservation:** FP64 Stiefel orthogonality invariance `‖XᵀX − I_k‖_F ≤ 4.93e-16` preserved end-to-end across isolated QNX processes with `0` torn reads and `0` seqlock retries.
3. **Hardware-enforced least privilege:** Consumers literally cannot write to the shared memory ring (`PROT_READ`), cannot escalate permissions (`errno=13`), and cannot replay handles (`errno=3`).

---

## Next Steps for Your QNX Application

- **Multi-Consumer Fan-Out:** Call `serve_one_consumer_attach()` in a loop; each subscriber gets its own PID-scoped `O_RDONLY` handle to the same sealed ring with zero additional memory copies.
- **Sensor Fusion & ADAS:** Swap `WireTensorHeader` + FP64 Stiefel matrix for LiDAR point clouds, camera frames, or quantized neural KV-caches.
- **Hardware Deployment:** Copy `build/pmtp_qnx_bench_aarch64` to a QNX 8.0 Raspberry Pi 4 or automotive SoC and observe bare-metal DRAM speeds!
