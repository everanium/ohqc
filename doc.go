// Package ohqc implements the OHQC post-quantum Hamming Quasi-Cyclic key
// encapsulation mechanism (OHQC-1, OHQC-3, OHQC-5) hardened with the 512-bit
// Origami-512 ARX + 2-adic T-function + reflection permutation, wide-block
// Origami-AONT message pre-conditioning, dual-PRG symmetric derivation, and
// dual blinded Fujisaki-Okamoto ciphertext verification.
//
// Fixed-weight support sets are sampled via division-free 192-bit fixed-point
// Robert Floyd sampling, omega-sized Knuth Batcher odd-even merge sorting, and
// hybrid constant-time Step 3 word scatter (9/10-stage 512/1024-slot coalesced
// monotone Nassimi-Sahni butterfly routing on purego and arm64 NEON; 100%
// register-resident ZMM/YMM/XMM word accumulators on x86-64 SIMD tiers).
// All primitives execute in constant time with respect to secret inputs and
// scrub temporary stack buffers, pooled scratch arenas, SIMD vector registers,
// and scratch general-purpose registers before returning.
//
// # Parameter Sets
//
// The package provides three NIST security categories:
//
//   - OHQC-1 (Category 1, n = 17,669, omega = 67, omega_r = omega_e = 76,
//     RS[46, 16, 31] + Dup_3-RM(1,7), log2(DFR) = -127.9):
//     2,241 B public key, 4,433 B ciphertext, 32 B secret seed, 32 B shared secret.
//   - OHQC-3 (Category 3, n = 35,851, omega = 101, omega_r = omega_e = 114,
//     RS[56, 24, 33] + Dup_5-RM(1,7), log2(DFR) = -196.4):
//     4,514 B public key, 8,978 B ciphertext, 32 B secret seed, 32 B shared secret.
//   - OHQC-5 (Category 5, n = 57,637, omega = 132, omega_r = omega_e = 150,
//     RS[90, 32, 59] + Dup_5-RM(1,7), log2(DFR) = -257.0):
//     7,237 B public key, 14,421 B ciphertext, 32 B secret seed, 32 B shared secret.
//
// # Hardware Acceleration and Runtime Dispatch
//
// At package initialization, the highest supported instruction-set tier is
// selected automatically:
//
//   - x86-64 (amd64): [TierAVX512] ("avx512"), [TierAVX2] ("avx2"),
//     [TierPCLMUL] ("pclmul"), or [TierPureGo] ("purego").
//   - ARM64 (arm64): [TierARM64] ("arm64") or [TierPureGo] ("purego").
//   - Other architectures: portable constant-time 64-bit [TierPureGo] ("purego").
//
// Use [Tier], [TierCode], [AvailableTiers], [SetTier], [SetTierCode], or the
// OHQC_FORCE_TIER / OHQC_TIER environment variables to inspect or override the
// active tier at runtime.
package ohqc
