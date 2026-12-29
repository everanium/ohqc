// Package ohqc implements the OHQC post-quantum Hamming Quasi-Cyclic key
// encapsulation mechanism (OHQC-1, OHQC-3, OHQC-5), hardening both the
// asymmetric quasi-cyclic code layer and the symmetric sponge/Fujisaki-Okamoto
// layer while preserving the exact primitive prime ring degrees
// (17,669 / 35,851 / 57,637) and serialized public-key, ciphertext,
// secret-seed, and shared-secret byte sizes (0 extra wire bytes) of FIPS 207
// HQC.
//
// Asymmetric code-layer hardening combines elevated max-key / quantum-balanced
// Hamming weights (OHQC-1: 73 / 76, 76; OHQC-3: 109 / 116, 116; OHQC-5:
// 141 / 152, 152) with a constant-time coset-equivariant Soft-Margin GMD-RS
// concatenated decoder: FHT-128 extracts both the syndrome-tie-broken byte and
// top-2 Walsh-Hadamard reliability margin (yielding margin 0 on multi-way peak
// ties), low-margin blocks are ranked via a public-index-packed Batcher
// odd-even merge sort ((margin_u << 16) | (u << 8) | alpha^u, zero secret
// memory lookups), modified-syndrome Berlekamp-Massey and degree-2*delta
// Chien/Forney evaluation execute across the complete even erasure schedule
// s in {0, 2, ..., 2*delta} (16 / 17 / 30 trials), and the valid candidate
// minimizing exact binary concatenated Hamming distance d_H(w, Encode(mp^(s)))
// is selected via constant-time forward re-encoding and SIMD/SWAR popcount
// (zero secret-indexed tables, 100% coset-equivariant Decode(C(m) ^ e') =
// m ^ Decode(e')).
//
// Fixed-weight support sets are sampled via a 320-bit division-free
// constant-time Robert Floyd sampler (floor(U * bound / 2^320), 40 bytes per
// coordinate, zero hardware divisions, per-vector total variation distance
// <= 2^-299.61 < 2^-296 and joint 3-vector TV <= 2^-298.02), omega-sized Knuth
// Batcher odd-even merge sorting, and hybrid constant-time Step 3 word scatter
// (9/10-stage 512/1024-slot coalesced monotone Nassimi-Sahni butterfly routing
// on purego and arm64 NEON; 100% register-resident ZMM/YMM/XMM word
// accumulators on x86-64 SIMD tiers). Symmetric hardening combines the 512-bit
// Origami-512 ARX + 2-adic T-function + reflection permutation, dual-stream
// OrigamiDerive XOF/PRG, wide-block OrigamiAONT message pre-conditioning, and
// dual blinded Fujisaki-Okamoto ciphertext verification accumulators. All
// primitives execute in constant time with respect to secret inputs and scrub
// temporary stack buffers, pooled scratch arenas, SIMD vector registers, and
// scratch general-purpose registers before returning.
//
// # Parameter Sets
//
// The package provides three NIST security categories:
//
//   - OHQC-1 (Category 1, n = 17,669, omega = 73, omega_r = omega_e = 76,
//     RS[46, 16, 31] + Dup_3-RM(1,7), Certified Model-2 GMD-RS DFR <= 2^-138.52):
//     2,241 B public key, 4,433 B ciphertext, 32 B secret seed, 32 B shared secret.
//   - OHQC-3 (Category 3, n = 35,851, omega = 109, omega_r = omega_e = 116,
//     RS[56, 24, 33] + Dup_5-RM(1,7), Certified Model-2 GMD-RS DFR <= 2^-204.57):
//     4,514 B public key, 8,978 B ciphertext, 32 B secret seed, 32 B shared secret.
//   - OHQC-5 (Category 5, n = 57,637, omega = 141, omega_r = omega_e = 152,
//     RS[90, 32, 59] + Dup_5-RM(1,7), Certified Model-2 GMD-RS DFR <= 2^-263.31):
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
