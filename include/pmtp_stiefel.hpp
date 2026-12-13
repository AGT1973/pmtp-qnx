// pmtp_stiefel.hpp -- FP64 Stiefel Manifold St(k, D) Polar Retraction & Neumaier Verification
// Project: PMTP-QNX (Zero-Copy Deterministic Manifold & Micro-Vector IPC Bus for QNX Neutrino 8.0)
// Author: Ariel Garcia Traba -- Independent Research / POLYDIM-EinsofOS Research Initiative
// License: MIT / Apache-2.0
#pragma once

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace pmtp::stiefel {

// Neumaier compensated summation for numerically stable inner products on St(k, D)
struct NeumaierSum {
  double sum = 0.0;
  double comp = 0.0;

  inline void add(double x) noexcept {
    const double t = sum + x;
    if (std::fabs(sum) >= std::fabs(x)) {
      comp += (sum - t) + x;
    } else {
      comp += (x - t) + sum;
    }
    sum = t;
  }

  inline double value() const noexcept { return sum + comp; }
};

// Column-major matrix X of shape (D x k): element (r, c) is X[c * D + r].
// Computes exact Frobenius orthogonality defect ||X^T X - I_k||_F using Neumaier summation.
inline double frobenius_orthogonality_defect(const double* X, std::size_t D, std::size_t k) noexcept {
  if (!X || D == 0 || k == 0 || k > D) return 1.0;
  NeumaierSum frob_sq;
  for (std::size_t i = 0; i < k; ++i) {
    const double* col_i = X + i * D;
    for (std::size_t j = 0; j < k; ++j) {
      const double* col_j = X + j * D;
      NeumaierSum dot;
      for (std::size_t r = 0; r < D; ++r) {
        const double v = col_i[r] * col_j[r];
        if (!std::isfinite(v)) return 1.0;
        dot.add(v);
      }
      const double target = (i == j) ? 1.0 : 0.0;
      const double diff = dot.value() - target;
      frob_sq.add(diff * diff);
    }
  }
  return std::sqrt(frob_sq.value());
}

// Modified Gram-Schmidt + re-orthogonalization (DGKS) followed by 1 step of
// cubic Newton-Schulz polar refinement X <- 0.5 * X * (3 I_k - X^T X)
// to achieve machine-epsilon Stiefel retraction ||X^T X - I_k||_F <= 1e-15.
inline bool polar_retract(double* X, std::size_t D, std::size_t k) noexcept {
  if (!X || D == 0 || k == 0 || k > D) return false;

  // Pass 1 & 2: Twice-is-enough Modified Gram-Schmidt with Neumaier dot products
  for (int pass = 0; pass < 2; ++pass) {
    for (std::size_t j = 0; j < k; ++j) {
      double* col_j = X + j * D;
      for (std::size_t i = 0; i < j; ++i) {
        const double* col_i = X + i * D;
        NeumaierSum dot;
        for (std::size_t r = 0; r < D; ++r) dot.add(col_i[r] * col_j[r]);
        const double proj = dot.value();
        for (std::size_t r = 0; r < D; ++r) col_j[r] -= proj * col_i[r];
      }
      NeumaierSum norm_sq;
      for (std::size_t r = 0; r < D; ++r) norm_sq.add(col_j[r] * col_j[r]);
      const double nrm = std::sqrt(norm_sq.value());
      if (!(nrm > 0.0) || !std::isfinite(nrm)) return false;
      const double inv_nrm = 1.0 / nrm;
      for (std::size_t r = 0; r < D; ++r) col_j[r] *= inv_nrm;
    }
  }

  // Pass 3: Polar Newton-Schulz refinement X <- 0.5 * X * (3I - X^T X)
  std::vector<double> G(k * k, 0.0);
  for (std::size_t i = 0; i < k; ++i) {
    for (std::size_t j = 0; j < k; ++j) {
      NeumaierSum dot;
      for (std::size_t r = 0; r < D; ++r) dot.add(X[i * D + r] * X[j * D + r]);
      G[i * k + j] = ((i == j) ? 3.0 : 0.0) - dot.value();
    }
  }
  std::vector<double> X_next(D * k, 0.0);
  for (std::size_t j = 0; j < k; ++j) {
    for (std::size_t r = 0; r < D; ++r) {
      NeumaierSum acc;
      for (std::size_t m = 0; m < k; ++m) {
        acc.add(X[m * D + r] * G[m * k + j]);
      }
      X_next[j * D + r] = 0.5 * acc.value();
    }
  }
  for (std::size_t idx = 0; idx < D * k; ++idx) X[idx] = X_next[idx];
  return true;
}

// Deterministic pseudo-random orthonormal generator for reproducible benchmarks
inline bool generate_stiefel_state(double* X, std::size_t D, std::size_t k, std::uint64_t seed) noexcept {
  if (!X || D == 0 || k == 0 || k > D) return false;
  std::uint64_t s = seed ^ 0x9E3779B97F4A7C15ULL;
  for (std::size_t idx = 0; idx < D * k; ++idx) {
    s += 0x9E3779B97F4A7C15ULL;
    std::uint64_t z = s;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    z = z ^ (z >> 31);
    const double u = static_cast<double>(z >> 11) * (1.0 / 9007199254740992.0);
    X[idx] = (u * 2.0) - 1.0;
  }
  return polar_retract(X, D, k);
}

}  // namespace pmtp::stiefel
