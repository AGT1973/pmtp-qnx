// pmtp_ring.hpp  --  PMTP v3 "Sealed Ring": nucleo portable (C++20)
//
// Idea central: el lector NO escribe NUNCA en el anillo. Por eso el anillo puede
// mapearse PROT_READ en el lector (Linux) / FILE_MAP_READ (Windows) y la MMU
// hace cumplir la inmutabilidad. La consistencia (lecturas desgarradas) se
// resuelve con un seqlock optimista, no con contadores de lectores compartidos.
//
// Reglas de oro de este archivo:
//   1. Solo escalares de 64 bits, alineados, siempre lock-free (static_assert).
//   2. Nada de std::mutex / condition_variable / punteros dentro de la memoria
//      compartida: el layout es POD y se valida en cada attach().
//   3. Los lectores solo hacen LOADS atomicos (mov). Jamas RMW (lock cmpxchg
//      sobre una pagina de solo lectura provoca #PF aunque falle la comparacion).
//   4. Toda la geometria se copia a variables locales en attach(): la memoria
//      compartida no es de confianza una vez validada (evita TOCTOU).
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <thread>

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
#include <immintrin.h>
#endif

namespace pmtp {

inline constexpr std::uint64_t kMagic = 0x504D54503352494EULL;  // etiqueta arbitraria
inline constexpr std::uint32_t kVersion = 3;
inline constexpr std::size_t kLine = 64;
inline constexpr std::size_t kPage = 4096;
inline constexpr std::uint32_t kMaxSlots = 1u << 16;
inline constexpr std::uint64_t kMaxPayload = 1ull << 32;

#if defined(__cpp_lib_atomic_ref) && __cpp_lib_atomic_ref >= 201806L
static_assert(std::atomic_ref<std::uint64_t>::is_always_lock_free,
              "Se requieren atomicos de 64 bits lock-free: si no, el cerrojo oculto es local al proceso");
static_assert(std::atomic_ref<std::uint64_t>::required_alignment <= 8);
#else
static_assert(__atomic_always_lock_free(sizeof(std::uint64_t), nullptr),
              "Se requieren atomicos de 64 bits lock-free");
#endif

enum class Status : int {
  Ok = 0,
  BadArgs,
  BadLayout,
  NotReady,
  Torn,             // no se obtuvo una instantanea estable (agotados los reintentos)
  Overwritten,      // la generacion pedida ya fue reutilizada
  BufferTooSmall,
  ChecksumMismatch  // instantanea estable, pero el contenido no coincide con su huella
};

inline const char* to_string(Status s) noexcept {
  switch (s) {
    case Status::Ok: return "Ok";
    case Status::BadArgs: return "BadArgs";
    case Status::BadLayout: return "BadLayout";
    case Status::NotReady: return "NotReady";
    case Status::Torn: return "Torn";
    case Status::Overwritten: return "Overwritten";
    case Status::BufferTooSmall: return "BufferTooSmall";
    case Status::ChecksumMismatch: return "ChecksumMismatch";
  }
  return "?";
}

// ---------------------------------------------------------------- layout (POD)
struct alignas(kPage) RingHeader {
  std::uint64_t magic;
  std::uint32_t version;
  std::uint32_t slot_count;     // potencia de 2
  std::uint64_t payload_bytes;  // multiplo de 8
  std::uint64_t slot_stride;    // multiplo de 64
  std::uint64_t total_bytes;    // multiplo de 4096
  alignas(kLine) std::uint64_t latest;  // ultima generacion publicada (solo la escribe el productor)
};
static_assert(sizeof(RingHeader) == kPage);

struct alignas(kLine) SlotHeader {
  std::uint64_t seq;         // par = estable, impar = el productor esta escribiendo
  std::uint64_t generation;
  std::uint64_t length;      // bytes validos del payload
  std::uint64_t checksum;    // huella de deteccion de corrupcion accidental (NO criptografica)
};
static_assert(sizeof(SlotHeader) == kLine);

struct Geometry {
  std::uint32_t slots = 0;
  std::uint64_t payload = 0;
  std::uint64_t stride = 0;
  std::uint64_t total = 0;  // redondeado a pagina
};

constexpr std::uint64_t round_up(std::uint64_t v, std::uint64_t a) noexcept { return (v + a - 1) / a * a; }

inline bool make_geometry(std::uint32_t slots, std::uint64_t payload, Geometry& g) noexcept {
  if (slots < 2 || slots > kMaxSlots || (slots & (slots - 1)) != 0) return false;
  if (payload == 0 || payload > kMaxPayload || payload % 8 != 0) return false;
  g.slots = slots;
  g.payload = payload;
  g.stride = round_up(sizeof(SlotHeader) + payload, kLine);
  g.total = round_up(kPage + static_cast<std::uint64_t>(slots) * g.stride, kPage);  // <= 2^16 * 2^32: no desborda
  return true;
}

// ---------------------------------------------------------------- helpers
namespace detail {

#if defined(__cpp_lib_atomic_ref) && __cpp_lib_atomic_ref >= 201806L
inline std::uint64_t ld(const std::uint64_t& x, std::memory_order mo) noexcept {
  // const_cast solo para poder construir atomic_ref; aqui jamas se escribe.
  return std::atomic_ref<std::uint64_t>(const_cast<std::uint64_t&>(x)).load(mo);
}
inline void st(std::uint64_t& x, std::uint64_t v, std::memory_order mo) noexcept {
  std::atomic_ref<std::uint64_t>(x).store(v, mo);
}
#else
inline int to_builtin_mo(std::memory_order mo) noexcept {
  switch (mo) {
    case std::memory_order_relaxed: return __ATOMIC_RELAXED;
    case std::memory_order_consume: return __ATOMIC_CONSUME;
    case std::memory_order_acquire: return __ATOMIC_ACQUIRE;
    case std::memory_order_release: return __ATOMIC_RELEASE;
    case std::memory_order_acq_rel: return __ATOMIC_ACQ_REL;
    case std::memory_order_seq_cst: return __ATOMIC_SEQ_CST;
  }
  return __ATOMIC_SEQ_CST;
}
inline std::uint64_t ld(const std::uint64_t& x, std::memory_order mo) noexcept {
  return __atomic_load_n(&x, to_builtin_mo(mo));
}
inline void st(std::uint64_t& x, std::uint64_t v, std::memory_order mo) noexcept {
  __atomic_store_n(&x, v, to_builtin_mo(mo));
}
#endif

inline void cpu_relax() noexcept {
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
  _mm_pause();
#elif defined(__aarch64__)
  asm volatile("yield");
#endif
}

inline void backoff(int attempt) noexcept {
  if (attempt < 64) cpu_relax();
  else std::this_thread::yield();  // si el productor fue desalojado a mitad de publish, cedemos CPU
}

inline void copy_in(std::uint64_t* shared_dst, const std::uint64_t* src, std::size_t n) noexcept {
  for (std::size_t i = 0; i < n; ++i) st(shared_dst[i], src[i], std::memory_order_relaxed);
}
inline void copy_out(std::uint64_t* dst, const std::uint64_t* shared_src, std::size_t n) noexcept {
  for (std::size_t i = 0; i < n; ++i) dst[i] = ld(shared_src[i], std::memory_order_relaxed);
}

inline std::uint64_t checksum(const std::uint64_t* w, std::size_t n) noexcept {
  std::uint64_t h = 0x9E3779B97F4A7C15ULL ^ n;
  for (std::size_t i = 0; i < n; ++i) {
    h ^= w[i];
    h *= 0x9FB21C651E98DF25ULL;
    h ^= h >> 29;
  }
  return h;
}

inline bool aligned8(const void* p) noexcept { return (reinterpret_cast<std::uintptr_t>(p) & 7u) == 0; }

// Valida la cabecera y copia la geometria a memoria local (anti-TOCTOU).
inline Status parse_header(const void* base, std::size_t mapped, Geometry& g) noexcept {
  if (!base || mapped < sizeof(RingHeader) || (reinterpret_cast<std::uintptr_t>(base) & (kPage - 1)) != 0)
    return Status::BadArgs;
  const auto* h = static_cast<const RingHeader*>(base);
  if (ld(h->magic, std::memory_order_acquire) != kMagic) return Status::BadLayout;
  if (h->version != kVersion) return Status::BadLayout;
  Geometry want;
  if (!make_geometry(h->slot_count, h->payload_bytes, want)) return Status::BadLayout;
  if (h->slot_stride != want.stride || h->total_bytes != want.total) return Status::BadLayout;  // recalculamos, no confiamos
  if (want.total > mapped) return Status::BadLayout;
  g = want;
  return Status::Ok;
}

}  // namespace detail

// ---------------------------------------------------------------- Productor
class Producer {
 public:
  // Formatea una region RW recien creada (cero-inicializada por el SO).
  static Status format(void* base, std::size_t bytes, std::uint32_t slots, std::uint64_t payload) noexcept {
    Geometry g;
    if (!make_geometry(slots, payload, g)) return Status::BadArgs;
    if (!base || bytes < g.total || (reinterpret_cast<std::uintptr_t>(base) & (kPage - 1)) != 0) return Status::BadArgs;
    auto* h = static_cast<RingHeader*>(base);
    h->version = kVersion;
    h->slot_count = g.slots;
    h->payload_bytes = g.payload;
    h->slot_stride = g.stride;
    h->total_bytes = g.total;
    detail::st(h->latest, 0, std::memory_order_relaxed);
    detail::st(h->magic, kMagic, std::memory_order_release);  // se publica el layout al final
    return Status::Ok;
  }

  Status open(void* base, std::size_t bytes) noexcept {
    Status s = detail::parse_header(base, bytes, g_);
    if (s != Status::Ok) return s;
    base_ = static_cast<std::byte*>(base);
    hdr_ = static_cast<RingHeader*>(base);
    gen_ = detail::ld(hdr_->latest, std::memory_order_acquire);
    return Status::Ok;
  }

  // Publica un tensor (len multiplo de 8, buffer alineado a 8). Nunca bloquea: no hay leases que esperar.
  Status publish(const void* src, std::size_t len, std::uint64_t* gen_out = nullptr) noexcept {
    using std::memory_order_relaxed;
    using std::memory_order_release;
    if (!hdr_ || !src || len == 0 || len > g_.payload || (len & 7u) != 0 || !detail::aligned8(src))
      return Status::BadArgs;
    const std::uint64_t g = gen_ + 1;
    SlotHeader* sh = slot(g);
    auto* dst = reinterpret_cast<std::uint64_t*>(reinterpret_cast<std::byte*>(sh) + sizeof(SlotHeader));
    const auto* words = static_cast<const std::uint64_t*>(src);
    const std::size_t n = len / 8;

    // Redondeo a par: si un productor anterior murio a mitad de publish dejo seq impar.
    const std::uint64_t s = detail::ld(sh->seq, memory_order_relaxed) & ~1ull;
    detail::st(sh->seq, s + 1, memory_order_relaxed);        // impar: "estoy escribiendo"
    std::atomic_thread_fence(memory_order_release);           // el impar debe verse ANTES que los datos
    detail::copy_in(dst, words, n);
    detail::st(sh->generation, g, memory_order_relaxed);
    detail::st(sh->length, len, memory_order_relaxed);
    detail::st(sh->checksum, detail::checksum(words, n), memory_order_relaxed);
    detail::st(sh->seq, s + 2, memory_order_release);         // par: los datos se ven ANTES que este valor
    detail::st(hdr_->latest, g, memory_order_release);
    gen_ = g;
    if (gen_out) *gen_out = g;
    return Status::Ok;
  }

  std::uint64_t generation() const noexcept { return gen_; }
  // Solo para pruebas: puntero al payload del slot de la generacion g (simula un "wild write" del propio productor).
  std::uint64_t* payload_for_test(std::uint64_t g) noexcept {
    return reinterpret_cast<std::uint64_t*>(reinterpret_cast<std::byte*>(slot(g)) + sizeof(SlotHeader));
  }

 private:
  SlotHeader* slot(std::uint64_t g) const noexcept {
    return reinterpret_cast<SlotHeader*>(base_ + kPage + (g & (g_.slots - 1)) * g_.stride);
  }
  std::byte* base_ = nullptr;
  RingHeader* hdr_ = nullptr;
  Geometry g_{};
  std::uint64_t gen_ = 0;
};

// ---------------------------------------------------------------- Consumidor
struct Meta {
  std::uint64_t generation = 0;
  std::size_t length = 0;
};
struct ReadStats {
  std::uint64_t attempts = 0;
  std::uint64_t retries = 0;
};

class Consumer {
 public:
  // `base` puede (y debe) ser una vista de SOLO LECTURA.
  Status attach(const void* base, std::size_t mapped_bytes) noexcept {
    Status s = detail::parse_header(base, mapped_bytes, g_);
    if (s != Status::Ok) return s;
    base_ = static_cast<const std::byte*>(base);
    return Status::Ok;
  }

  std::uint64_t latest() const noexcept {
    return base_ ? detail::ld(reinterpret_cast<const RingHeader*>(base_)->latest, std::memory_order_acquire) : 0;
  }

  // Copia la ultima generacion a `dst` y la valida (seqlock + huella). Nunca bloquea al productor.
  Status read_latest(void* dst, std::size_t cap, Meta* meta, ReadStats* stats = nullptr,
                     int max_attempts = 4096) const noexcept {
    if (!base_ || !dst || !detail::aligned8(dst)) return Status::BadArgs;
    for (int a = 0; a < max_attempts; ++a) {
      if (stats) ++stats->attempts;
      const std::uint64_t g = latest();
      if (g == 0) return Status::NotReady;
      Status s = try_read(g, dst, cap, meta);
      if (s == Status::Torn || s == Status::Overwritten) {
        if (stats) ++stats->retries;
        detail::backoff(a);
        continue;
      }
      return s;
    }
    return Status::Torn;
  }

  Status read_generation(std::uint64_t g, void* dst, std::size_t cap, Meta* meta, ReadStats* stats = nullptr,
                         int max_attempts = 4096) const noexcept {
    if (!base_ || !dst || !detail::aligned8(dst) || g == 0) return Status::BadArgs;
    for (int a = 0; a < max_attempts; ++a) {
      if (stats) ++stats->attempts;
      if (g > latest()) return Status::NotReady;
      Status s = try_read(g, dst, cap, meta);
      if (s == Status::Torn) {
        if (stats) ++stats->retries;
        detail::backoff(a);
        continue;
      }
      return s;  // Ok, Overwritten, ChecksumMismatch, ...
    }
    return Status::Torn;
  }

  // CONTROL NEGATIVO para demostraciones: lee sin validar nada. No usar en produccion.
  std::uint64_t naive_copy_UNSAFE(void* dst, std::size_t cap) const noexcept {
    const std::uint64_t g = latest();
    if (g == 0) return 0;
    const SlotHeader* sh = slot(g);
    const auto* src = reinterpret_cast<const std::uint64_t*>(reinterpret_cast<const std::byte*>(sh) + sizeof(SlotHeader));
    const std::size_t n = (cap < g_.payload ? cap : g_.payload) / 8;
    detail::copy_out(static_cast<std::uint64_t*>(dst), src, n);
    return g;
  }

  const Geometry& geometry() const noexcept { return g_; }

 private:
  const SlotHeader* slot(std::uint64_t g) const noexcept {
    return reinterpret_cast<const SlotHeader*>(base_ + kPage + (g & (g_.slots - 1)) * g_.stride);
  }

  // Un intento. Torn = hay que reintentar.
  Status try_read(std::uint64_t g, void* dst, std::size_t cap, Meta* meta) const noexcept {
    using std::memory_order_acquire;
    using std::memory_order_relaxed;
    const SlotHeader* sh = slot(g);
    const auto* src = reinterpret_cast<const std::uint64_t*>(reinterpret_cast<const std::byte*>(sh) + sizeof(SlotHeader));

    const std::uint64_t s1 = detail::ld(sh->seq, memory_order_acquire);
    if (s1 & 1u) return Status::Torn;
    const std::uint64_t gen = detail::ld(sh->generation, memory_order_relaxed);
    const std::uint64_t len = detail::ld(sh->length, memory_order_relaxed);
    const std::uint64_t cs = detail::ld(sh->checksum, memory_order_relaxed);

    // `len` aun no es de fiar (puede ser basura de una instantanea rota): se acota antes de copiar.
    std::uint64_t ncopy = len < g_.payload ? len : g_.payload;
    if (ncopy > cap) ncopy = cap;
    detail::copy_out(static_cast<std::uint64_t*>(dst), src, static_cast<std::size_t>(ncopy / 8));

    std::atomic_thread_fence(memory_order_acquire);          // los datos se leyeron ANTES de re-mirar seq
    const std::uint64_t s2 = detail::ld(sh->seq, memory_order_relaxed);
    if (s1 != s2) return Status::Torn;

    // A partir de aqui la instantanea es estable y gen/len/cs/datos son coherentes entre si.
    if (gen != g) return Status::Overwritten;
    if (len == 0 || len > g_.payload || (len & 7u) != 0) return Status::BadLayout;
    if (len > cap) return Status::BufferTooSmall;
    if (detail::checksum(static_cast<const std::uint64_t*>(dst), static_cast<std::size_t>(len / 8)) != cs)
      return Status::ChecksumMismatch;
    if (meta) {
      meta->generation = gen;
      meta->length = static_cast<std::size_t>(len);
    }
    return Status::Ok;
  }

  const std::byte* base_ = nullptr;
  Geometry g_{};
};

}  // namespace pmtp
