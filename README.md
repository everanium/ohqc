## OHQC: Origami-Hardened Hamming Quasi-Cyclic Post-Quantum KEM (OHQC-1, OHQC-3, OHQC-5) Go + Assembly Reference Library

Go + Assembly reference implementation of the **OHQC** post-quantum key encapsulation mechanism across NIST Security Categories 1, 3, and 5 (**OHQC-1**, **OHQC-3**, **OHQC-5**). **OHQC** hardens **both the asymmetric quasi-cyclic code layer and the symmetric sponge/Fujisaki-Okamoto layer** over GF(2)[X]/(X^n - 1) (ord_n(2) = n - 1) while preserving the **exact primitive prime ring degrees (17,669 / 35,851 / 57,637) and exact public-key, ciphertext, secret-seed, and shared-secret byte sizes (0 extra wire bytes)** of FIPS 207 HQC:
1. **Elevated Max-Key / Quantum-Balanced Hamming Weights & Coset-Equivariant Soft-Margin GMD-RS Decoding**: Weights (73 / 76, 76), (109 / 116, 116), and (141 / 152, 152) raise classical Key-Recovery ISD to 146.7 / 218.1 / 281.7 bits under MAGE-Stern (147.8 / 218.9 / 282.4 bits under 2-level asymmetric BJMM with cyclic DOOM; +11.7 / +15.8 / +17.8 Key-Recovery bits over FIPS 207 HQC), raise overall KEM-minimum classical security by +9.3 / +12.4 / +13.8 bits (623x / 5,263x / 14,048x classical work factor gain), and raise four-list KT17 quantum walk security by +5.4 / +7.5 / +8.6 bits (81.6 / 118.1 / 150.7 quantum gate bits). Constant-time **Soft-Margin GMD-RS** concatenated decoding certifies Model-2 DFR upper bounds <= 2^-138.52 (OHQC-1), <= 2^-204.57 (OHQC-3), and <= 2^-263.31 (OHQC-5) with 320-bit division-free Robert Floyd fixed-weight sampling (per-vector TV <= 2^-299.61 < 2^-296), strict public-key and ciphertext canonicality enforcement, and constant-time implicit rejection.
2. **Origami-512 & `OrigamiDerive` Dual-Stream Symmetric Layer**: 16-round 512-bit invertible permutation combining single-cycle 2-adic `tstep64(x) = x + ((x * x) | c)` (`(c & 5) == 5`), 64-bit bit-reversal, involutive `fold1d` and pair-hyperplane-crease reflections, and 3-stage 8-lane ARX butterflies, XOR-combined with domain-separated SHAKE256 (FIPS 202).
3. **Origami-AONT Wide-Block Pre-Conditioning & Dual Blinded FO Verification**: Keyed Feistel + `fold1d` all-or-nothing bijection over 128-bit (OHQC-1), 192-bit (OHQC-3), and 256-bit (OHQC-5) message payloads, paired with unconditional Fujisaki-Okamoto re-encryption and dual blinded ciphertext accumulators (Origami-512 + SHAKE256) hardened against partial-codeword and side-channel distinguishers.

Paper (Preprint): **[OHQC, OHQC-OML, and Origami-512 (Zenodo DOI: 10.5281/zenodo.25777781)](https://doi.org/10.5281/zenodo.25777781)**. Companion C99 + Assembly reference library: **[everanium/ohqc-c](https://github.com/everanium/ohqc-c)**. Pure-FIPS 202 companion libraries: **[everanium/hqc](https://github.com/everanium/hqc)** (Go) and **[everanium/hqc-c](https://github.com/everanium/hqc-c)** (C99).

[![Go Reference](https://pkg.go.dev/badge/github.com/everanium/ohqc.svg)](https://pkg.go.dev/github.com/everanium/ohqc)
[![golangci-lint](https://img.shields.io/badge/golangci--lint-passing-green)](https://golangci-lint.run)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](https://github.com/everanium/ohqc)
[![License: Apache-2.0 / MIT](https://img.shields.io/badge/License-Apache_2.0_OR_MIT-blue.svg)](#license)
[![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.25777781-blue.svg)](https://doi.org/10.5281/zenodo.25777781)

---

## Overview

`ohqc` instantiates the Hamming Quasi-Cyclic (HQC) code-based KEM paradigm ([Aguilar Melchor et al., IEEE Trans. Inf. Theory 2018](https://doi.org/10.1109/TIT.2018.2804444)) over primitive prime degrees n (2 primitive modulo n, so X^n - 1 = (X - 1) * Phi_n(X) over GF(2)) with six defense-in-depth structural layers across both the asymmetric code and symmetric Fujisaki-Okamoto transforms:

- **Elevated Max-Key / Quantum-Balanced Hamming Weights at Zero Extra Wire Bytes**: Asymmetric weights (omega / omega_r, omega_e) = (73 / 76, 76) for OHQC-1, (109 / 116, 116) for OHQC-3, and (141 / 152, 152) for OHQC-5 equalize Key-Recovery ISD with Ciphertext-Joint ISD under cyclic DOOM at zero wire-byte overhead, raising Key-Recovery complexity to 146.7 / 218.1 / 281.7 bits under MAGE-Stern (147.8 / 218.9 / 282.4 bits under 2-level asymmetric BJMM; +11.7 / +15.8 / +17.8 Key-Recovery bits over FIPS 207 HQC), raising overall KEM-minimum classical security by +9.3 / +12.4 / +13.8 bits (623x / 5,263x / 14,048x work factor gain), and raising four-list KT17 quantum walk security by +5.4 / +7.5 / +8.6 bits (81.6 / 118.1 / 150.7 quantum gate bits).
- **Constant-Time Coset-Equivariant Soft-Margin GMD-RS Concatenated Decoder**: Extracts both the 8-bit information-set syndrome-tie-broken byte and top-2 Walsh-Hadamard reliability margin from 7-stage 128-point Fast Hadamard Transforms (`FHT128Decode`) across all SIMD and scalar kernels (automatically yielding margin 0 on multi-way peak ties), ranks low-margin blocks via a public-index-packed Batcher odd-even merge sort ((margin_u << 16) | (u << 8) | alpha^u, zero secret memory lookups), evaluates the complete even errors-and-erasures schedule s in {0, 2, ..., 2 * delta} (16 / 17 / 30 trials) via modified-syndrome Berlekamp-Massey and degree-2 * delta Chien/Forney evaluation over GF(2^8) = GF(2)[z] / (z^8 + z^4 + z^3 + z + 1) (`0x11B`, primitive element alpha = `0x03`), and selects the valid candidate minimizing exact binary concatenated Hamming distance d_H(w, Encode(mp^(s))) via constant-time forward re-encoding and SIMD/SWAR popcount (zero secret-indexed tables, 100% coset-equivariant Decode(C(m) ⊕ e') = m ⊕ Decode(e'), Certified Model-2 DFR upper bounds <= 2^-138.52 / 2^-204.57 / 2^-263.31 with global ML displacement union bound <= 2^-256.94 / 2^-293.12 / 2^-485.76).
- **320-Bit Division-Free Constant-Time Floyd Fixed-Weight Sampler**: Consumes 40 bytes (320 bits) per sampled coordinate (floor(U * bound / 2^320) via five 64x64->128-bit multiplies in `multiplyHigh320`, zero hardware divisions across 64-bit and 32-bit targets), bounding single-vector total variation distance to <= 2^-299.61 (< 2^-296; joint 3-vector encryption TV <= 2^-298.02) — exceeding Category 5 2^-256 uniformity by over 40 bits — followed by omega-sized Knuth Batcher odd-even merge sort, constant-shift `ctSingleBit64` mask generation, and hybrid Step 3 constant-time word scatter: on `purego` and `arm64` NEON, sorted `(wIdx, bitMask)` pairs route through a 9/10-stage (512/1024-slot) coalesced monotone Nassimi-Sahni butterfly routing network (backward adjacent-word coalescing, LSB-first barrel stream compaction, and MSB-to-LSB butterfly expansion with O(omega) upper-half pruning when half >= omega); on x86-64 SIMD tiers (`avx512` 16-word `Loop16`, `avx2` 8-word `Loop8`, `pclmul` 4-word `Loop4`), Step 3 executes 100% register-resident inside ZMM/YMM/XMM accumulators, avoiding 12–16 KiB L1D scratch-buffer traffic while preserving bit-identical output across all tiers.
- **Overflow-Safe Binary Polynomial Arithmetic in GF(2)[X]/(X^n - 1)**: Hierarchical 3-way and 2-way Karatsuba decomposition (288 = 3 * 3 * 32 words for OHQC-1, 576 = 2 * 288 words for OHQC-3, 960 = 3 * 320 words for OHQC-5) achieves zero intermediate degree growth and zero (1 + X) divisions, followed by single-pass cyclic folding modulo X^n - 1.
- **Origami-512 Dual-Stream PRF, Origami-AONT, and Blinded FO Equality**: Every symmetric expansion in `OrigamiDerive` XORs an independent SHAKE256 stream with a 256-bit rate Origami-512 duplex-counter stream; `OrigamiAONT` couples all k message bytes across `pkDigest` and `salt` prior to RS + RM encoding; and `Decaps` unconditionally re-encrypts the candidate message and compares (u, v) against (u', v') through per-decapsulation blinded Origami-512 and SHAKE256 accumulators.
- **Zero External Crypto Heap Escapes & Full Register/Stack Hygiene**: Includes an internal zero-allocation value-struct Keccak-f[1600] / SHAKE256 sponge (`go.mod` depends solely on `golang.org/x/sys`), pooled scratch arenas (0 allocs/op steady-state across `KeyGenDerand1`..`KeyGenDerand5`, `PublicKey1.EncapsDerand`..`PublicKey5.EncapsDerand`, `ExpandedSecretKey1.Decaps`..`ExpandedSecretKey5.Decaps`, and `DecapsFromSeed1`..`DecapsFromSeed5`), concurrency-safe `ExpandedSecretKey.Close()`, and verified stack/register scrubbing across all tiers.

---

## Public API

**See [`API.md`](API.md) for the complete function-by-function specification, exact Go signatures, type definitions, error values, and parameter sizes.**

| Category | Exported Symbols | Key / Seed | Ciphertext / State | Summary |
| :--- | :--- | :---: | :---: | :--- |
| **[Constants & Sizes](API.md#1-types-and-constants)** | `Version`, `VersionMajor`, `VersionMinor`, `VersionPatch`, `SecretKeySeedSize`, `SharedSecretSize`, `SaltSize`, `OHQC1*`, `OHQC3*`, `OHQC5*` (`PublicKeySize`, `CiphertextSize`, `CoinsSize`, `MessageSize`, `Omega`, `OmegaR`, `OmegaE`) | 32–7,237 B | 4,433–14,421 B | Semantic version constants, elevated Hamming weights, and exact byte-length constants for OHQC-1, OHQC-3, and OHQC-5 |
| **[Tier Types & Dispatch](API.md#2-runtime-dispatch-self-test-and-memory-zeroization)** | `TierID`, `TierAuto`, `TierPureGo`, `TierPCLMUL`, `TierAVX2`, `TierAVX512`, `TierARM64`, `TierARMCrypto`, `Tier`, `TierCode`, `AvailableTiers`, `SetTier`, `SetTierCode`, `UseHardwareAcceleration`, `SelfTest`, `Zeroize` | — | — | Runtime ISA tier introspection/override (`OHQC_FORCE_TIER` / `OHQC_TIER`), CAST `SelfTest`, and DSE-safe `Zeroize` |
| **[Typed KEM (OHQC-1/3/5)](API.md#3-strongly-typed-kem-api-ohqc-1-ohqc-3-ohqc-5)** | `PublicKey1`..`PublicKey5`, `ExpandedSecretKey1`..`ExpandedSecretKey5`, `KeyGen1`..`KeyGen5`, `KeyGenDerand1`..`KeyGenDerand5`, `ParsePublicKey1`..`ParsePublicKey5`, `ExpandSecretKey1`..`ExpandSecretKey5`, `DecapsFromSeed1`..`DecapsFromSeed5` | 32–7,237 B | 4,433–14,421 B | Compile-time sized KEM types and zero-allocation `Encaps*` / `Decaps*` methods with `Close()` zeroization |
| **[Polymorphic `ParamSet` API](API.md#4-polymorphic-paramset-kem-api)** | `ParamSet` (`OHQC1`, `OHQC3`, `OHQC5`), `PublicKey`, `ExpandedSecretKey`, `KeyGen`, `KeyGenDerand`, `ParsePublicKey`, `ExpandSecretKey`, `Encaps`, `EncapsDerand`, `DecapsFromSeed` | 32–7,237 B | 4,433–14,421 B | Algorithm-agile KEM interface parameterized by `ParamSet` |
| **[Low-Level Primitives](API.md#5-low-level-cryptographic-primitives)** | `OrigamiPermute512`, `OrigamiPermute512Inv`, `OrigamiDerive`, `OrigamiAONT`, `OrigamiAONTInv`, `GF256Mul`, `GF256Inv` | 1–64 B | 1–64 B | 512-bit Origami-512 bijection and inverse, dual-stream KDF/PRG, wide-block AONT bijection, and constant-time GF(2^8) arithmetic |

---

## Cryptographic Constructions & Parameters

### 1. Parameter Sets (OHQC-1, OHQC-3, OHQC-5)

Every parameter set uses a prime ring degree n for which 2 generates the multiplicative group (Z/nZ)* (ord_n(2) = n - 1), preventing non-trivial cyclotomic factor splitting of (X^n - 1) / (X - 1) over GF(2):

| Parameter | OHQC-1 (Cat 1) | OHQC-3 (Cat 3) | OHQC-5 (Cat 5) |
| :--- | :---: | :---: | :---: |
| Ring degree n (ord_n(2) = n - 1) | 17,669 | 35,851 | 57,637 |
| 64-bit polynomial words W (topBits / topMask) | 277 (5 / `0x1F`) | 561 (11 / `0x7FF`) | 901 (37 / `0x1FFFFFFFFF`) |
| Packed polynomial bytes UBytes (unusedMask) | 2,209 (`0xE0`) | 4,482 (`0xF8`) | 7,205 (`0xE0`) |
| Secret key support weight omega (x, y) | **73** | **109** | **141** |
| Encryption weights omega_r (r1, r2) / omega_e (e) | **76 / 76** | **116 / 116** | **152 / 152** |
| Fixed-weight Floyd sampler precision & per-vector TV | 320 b (<= 2^-302.23) | 320 b (<= 2^-300.60) | 320 b (<= 2^-299.61) |
| Outer Reed-Solomon [n1, k, 2 * delta + 1] over GF(2^8) | [46, 16, 31] (delta = 15) | [56, 24, 33] (delta = 16) | [90, 32, 59] (delta = 29) |
| Inner Dup_m-RM(1,7) multiplicity m_dup (n2 bits) | 3 (384 b) | 5 (640 b) | 5 (640 b) |
| Soft-Margin GMD-RS even erasure trials (s = 0..2 * delta) | 16 trials | 17 trials | 30 trials |
| Truncated v words vWords = W - 1 (vBytes) | 276 (2,208 B) | 560 (4,480 B) | 900 (7,200 B) |
| **Public Key Size** (seed_pk [32] \|\| s [UBytes]) | **2,241 B** | **4,514 B** | **7,237 B** |
| **Ciphertext Size** (u [UBytes] \|\| v [vBytes] \|\| salt [16]) | **4,433 B** | **8,978 B** | **14,421 B** |
| **Secret Key Seed / Shared Secret / Coins** | 32 B / 32 B / 32 B | 32 B / 32 B / 40 B | 32 B / 32 B / 48 B |
| **Certified Model-2 Soft-Margin GMD-RS DFR** | **<= 2^-138.52** (< 2^-128) | **<= 2^-204.57** (< 2^-192) | **<= 2^-263.31** (< 2^-256) |
| Global Concatenated ML Displacement Union Bound | <= 2^-256.94 | <= 2^-293.12 | <= 2^-485.76 |
| **Classical KEM-Min Security (MAGE / 2L-BJMM DOOM)** | **144.3 / 146.5 b** (KR 146.7 / 147.8) | **214.7 / 216.2 b** (KR 218.1 / 218.9) | **277.7 / 279.4 b** (KR 281.7 / 282.4) |
| **Quantum KEM-Min Security (4-List KT17 Walk)** | **81.6 b** | **118.1 b** | **150.7 b** |

---

### 2. Origami-512 Permutation, `OrigamiDerive`, and Origami-AONT

1. **`OrigamiPermute512` & `OrigamiPermute512Inv` (16 Rounds, 512-Bit State `st[0..7]`)**:
   Each round r (0 <= r < 16) applies four invertible layers across the eight 64-bit lanes:
   - **2-Adic Single-Cycle T-Function & Bit-Reversal**: XORs `roundConst[8*r + i]`, applies the Klimov-Shamir single-cycle 2-adic map `tstep64(x, c) = (x + ((x * x) | c)) mod 2^64` where `(c & 5) == 5` (inverted in `OrigamiPermute512Inv` via 64-step 2-adic Hensel lifting), reverses all 64 bits (`bits.Reverse64` breaking 2-adic valuation monotonicity between high and low bit positions), rotates left by `laneRot[i]`, and applies the involutive threshold reflection `fold1d(x, tau1D[8*r + i])`.
   - **Pairwise Hyperplane Crease**: Applies the involutive conditional swap (a, b) -> (b, a) iff (a + b) mod 2^64 < `tauPair[r]` across adjacent lane pairs (0,1), (2,3), (4,5), (6,7).
   - **3-Stage 8-Lane ARX Butterfly**: Mixes stride-1, stride-2, and stride-4 lane pairs via modular addition and XOR-rotations ({13, 29, 41, 53}, {17, 31, 47, 59}, {19, 37, 43, 61}).
2. **`OrigamiDerive` Dual-Stream Hybrid PRG**:
   Encodes `(domainTag, seed, ctx)` into a canonical length-prefixed transcript and XORs SHAKE256("OHQC-v1-SHAKE" || transcript) with a 256-bit rate Origami-512 duplex-sponge + bit-reversed counter stream (`blk[4] ^= ctr`, `blk[5] ^= bitrev64(ctr)`), ensuring pseudorandom security holds whenever either Keccak-f[1600] or Origami-512 behaves as an ideal permutation.
3. **Origami-AONT Wide-Block Bijection**:
   Derives `(K[0..3], M[0..3])` from SHAKE256("OHQC-v1-AONT" || paramTag || pkDigest || salt) and transforms the k-byte message (2, 3, or 4 64-bit words) through an 8-round (16 B / 32 B) or 12-round (24 B) balanced/type-1 Feistel network keyed by `OrigamiPermute512` with alternating modular addition and XOR round couplings, terminated by masked `fold1d` reflections. Flipping any bit of the decoded RS payload diffuses across all k message bytes prior to `G(m, pkDigest, salt)` derivation.
4. **Strict Canonicality & Dual Blinded FO Verification**:
   - `ParsePublicKey*` rejects any public key whose trailing byte has non-zero bits in `unusedMask` (`0xFF << (n & 7)`).
   - `Decaps*` checks `canonOk` on `uRaw`, decodes w = v ⊕ Trunc(y * u mod (X^n - 1)) in constant time via Soft-Margin GMD-RS, unconditionally re-encrypts (u', v'), derives per-ciphertext blinding keys `(rhoOrig, rhoKeccak)` from `(blindSeed, H(ct))`, compares `OrigamiAcc(u, v) == OrigamiAcc(u', v')` and `KeyedSHAKE256Acc(u, v) == KeyedSHAKE256Acc(u', v')` in constant time, and blends `kReal` vs `kRej` via branchless bitmasks.

---

## Hardware Acceleration

At package initialization, `ohqc` probes CPU capabilities (`cpu_amd64.go`, `cpu_arm64.go`) and selects the highest supported tier:

| Tier | Architectures | Required ISA Extensions | Accelerated Hot Paths |
| :--- | :--- | :--- | :--- |
| **`avx512`** | Intel Ice Lake+, AMD Zen 4+ | AVX-512F/BW/DQ/VL + VPCLMULQDQ + GFNI | 8-way transposed ZMM `OrigamiDerive` counter squeeze + batched absorb + immediate-shuffle ZMM Origami-512, 512-bit ZMM `VPCLMULQDQ` batched 8x8 Karatsuba polynomial leaves, ZMM top-2 FHT-128 soft-margin extraction, degree-2 * delta GFNI (`VGF2P8MULB` / `VGF2P8AFFINEINVQB`) Soft-Margin GMD-RS trials with in-register SIMD RM(1,7) XOR-popcount distance scoring, 16-word register-resident ZMM support scatter, and `VPTERNLOGQ` Keccak-f[1600] |
| **`avx2`** | Intel Haswell+, AMD Zen 1+ | AVX + AVX2 + BMI1 + SSE4.1 + PCLMULQDQ (+ optional VEX VPCLMULQDQ / VEX GFNI) | 4-way transposed YMM `OrigamiDerive` counter squeeze + batched absorb + YMM Origami-512, pure-YMM `VPCLMULQDQ` / `PCLMULQDQ` batched 4x4 polynomial leaves, YMM top-2 FHT-128 soft-margin extraction, degree-2 * delta VEX GFNI / `VPSHUFB` GF(2^8) Soft-Margin GMD-RS trials with in-register SIMD RM(1,7) XOR-popcount distance scoring, 8-word register-resident YMM support scatter, and 64-bit BMI1 `ANDNQ` Keccak-f[1600] |
| **`pclmul`** | Intel Westmere+, AMD Bulldozer+ | SSE4.1 + PCLMULQDQ | 128-bit XMM `PCLMULQDQ` batched 2x2 polynomial leaves, SSE4.1 top-2 FHT-128 soft-margin extraction, degree-2 * delta `PSHUFB` GF(2^8) Soft-Margin GMD-RS trials with in-register XMM RM(1,7) XOR-popcount distance scoring, 4-word register-resident XMM support scatter, batched 64-bit GPR Origami-512, and 64-bit GPR Keccak-f[1600] |
| **`arm64`** | Apple Silicon, AWS Graviton, ARMv8-A+ | NEON (ASIMD) + PMULL (FEAT_PMULL) | 128-bit NEON `PMULL` / `PMULL2` batched 2x2 polynomial leaves, 64-bit GPR `RBIT` Origami-512 (batched absorb & counter squeeze), 64-bit GPR Keccak-f[1600], NEON top-2 FHT-128 soft-margin extraction, degree-2 * delta NEON `VTBL` GF(2^8) Soft-Margin GMD-RS trials with NEON `CNT` + `UADDLV` RM(1,7) XOR-popcount distance scoring, and 9/10-stage coalesced monotone butterfly support scatter |
| **`purego`** | All architectures (386, s390x, riscv64, wasm, ...) | Portable 64-bit Go | Constant-time stride-5 non-carrying `clmul64CT` + hierarchical Karatsuba, division-free 320-bit Floyd sampler (`multiplyHigh320`) with Knuth Batcher sort and 9/10-stage coalesced monotone butterfly support scatter, branchless top-2 FHT-128 margin extraction, and constant-time Soft-Margin GMD-RS with SWAR popcount distance scoring |

> **Register and stack zeroization:** Hardware assembly routines run with 0-byte stack frames (`NOSPLIT`) and scrub all touched SIMD vector registers (`PXOR` / `VPXOR` / `VPXORD`, executing `VZEROUPPER` strictly after vector register zeroing on x86-64; `VEOR` on V0..V31 on arm64) and scratch general-purpose registers before `RET`. Portable Go kernels execute inside `//go:noinline` body functions followed by sibling stack-frame and GPR scrubbers (`wipeKernelStack`, `wipeSoftwareStack`), while pooled scratch arenas (`kemScratch`, `polyMulScratch`, `amd64PolyArena`, `arm64PolyArena`) scrub active ranges before returning to `sync.Pool`. Verified by `TestFusedKernelsLeaveNoSecretInFrame` (`ohqc_zeroize*_test.go`).

---

## Benchmarks

### 1. x86-64 — Intel Core i7-11700K (Rocket Lake, 3.60 GHz, linux/amd64)

Single-goroutine latency in microseconds (µs/op, 0 allocs/op across `KeyGenDerand*`, `PublicKey*.EncapsDerand`, `ExpandedSecretKey*.Decaps`, and `DecapsFromSeed*`):

| Operation | `purego` (µs) | `pclmul` (µs) | `avx2` (µs) | `avx512` (µs) | Speedup (`avx512` vs `purego`) |
| :--- | ---: | ---: | ---: | ---: | :---: |
| **OHQC-1 KeyGen** | 498.3 | 155.4 | 82.1 | **53.0** | 9.4x |
| **OHQC-1 Encaps (`PublicKey1`)** | 952.4 | 284.7 | 174.5 | **124.8** | 7.6x |
| **OHQC-1 Encaps (raw pk bytes)** | 1,005.0 | 322.6 | 199.0 | **141.9** | 7.1x |
| **OHQC-1 Decaps (`ExpandedSecretKey1`)** | 2,936.0 | 652.4 | 330.6 | **252.3** | 11.6x |
| **OHQC-1 DecapsFromSeed** | 3,430.8 | 813.2 | 417.8 | **309.8** | 11.1x |
| **OHQC-3 KeyGen** | 1,248.6 | 283.2 | 155.7 | **101.1** | 12.3x |
| **OHQC-3 Encaps (`PublicKey3`)** | 2,437.4 | 555.5 | 347.1 | **244.4** | 10.0x |
| **OHQC-3 Encaps (raw pk bytes)** | 2,555.2 | 630.2 | 393.4 | **279.6** | 9.1x |
| **OHQC-3 Decaps (`ExpandedSecretKey3`)** | 5,720.0 | 1,150.6 | 647.4 | **487.4** | 11.7x |
| **OHQC-3 DecapsFromSeed** | 7,111.5 | 1,434.0 | 815.6 | **591.4** | 12.0x |
| **OHQC-5 KeyGen** | 2,563.6 | 469.1 | 268.7 | **175.4** | 14.6x |
| **OHQC-5 Encaps (`PublicKey5`)** | 5,182.4 | 908.1 | 593.5 | **424.8** | 12.2x |
| **OHQC-5 Encaps (raw pk bytes)** | 5,250.9 | 1,039.5 | 692.6 | **469.3** | 11.2x |
| **OHQC-5 Decaps (`ExpandedSecretKey5`)** | 17,489.4 | 2,312.9 | 1,144.6 | **852.6** | 20.5x |
| **OHQC-5 DecapsFromSeed** | 20,018.9 | 2,805.3 | 1,471.6 | **1,040.7** | 19.2x |
| `PolyMulMod` (OHQC-1 / 3 / 5) | 309.5 / 932.1 / 2,140.6 | 17.7 / 52.9 / 128.4 | 13.7 / 40.7 / 101.2 | **9.2 / 26.9 / 67.8** | 31.6x–34.6x |
| `FHT128Decode` (OHQC-1 / 3 / 5) | 57.4 / 81.9 / 132.1 | 6.4 / 8.9 / 14.4 | 2.0 / 2.6 / 4.2 | **1.5 / 1.9 / 3.0** | 39.5x–44.2x |
| `GMDRSDecodeCT` (OHQC-1 / 3 / 5) | 1,385.9 / 1,894.8 / 9,303.9 | 168.7 / 210.1 / 755.4 | 19.8 / 24.2 / 69.4 | **19.4 / 21.8 / 63.4** | 71.4x–146.8x |
| `RSDecodeCT` (OHQC-1 / 3 / 5) | 76.7 / 95.5 / 274.6 | 13.8 / 16.1 / 37.2 | 0.67 / 0.72 / 1.20 | **0.74 / 0.78 / 1.31** | 104.1x–210.1x |
| `ScatterSupport` (OHQC-1 / 3 / 5) | 6.61 / 13.24 / 14.59 | 4.06 / 12.25 / 25.61 | 2.04 / 6.09 / 12.62 | **1.23 / 3.85 / 7.70** | 1.9x–5.4x |
| `OrigamiPermute512` (ns/op) | 542.3 ns | 348.5 ns | 225.7 ns | **185.5 ns** | 2.9x |

> **Note on `avx2` sub-features (`OHQC_DISABLE_AVX2_SUBFEAT=1`):** On Rocket Lake (i7-11700K), default `avx2` utilizes VEX-encoded `VPCLMULQDQ` and `VGF2P8MULB` / `VGF2P8AFFINEINVQB` (GFNI). With `OHQC_DISABLE_AVX2_SUBFEAT=1` (baseline Haswell/Skylake/Zen 1–3 AVX2 without VEX GFNI or VEX VPCLMULQDQ), KeyGen measures 81.4 / 152.5 / 263.0 µs, Encaps (`PublicKey*`) measures 178.3 / 343.1 / 588.7 µs, Decaps measures 473.7 / 828.7 / 1,805.2 µs, DecapsFromSeed measures 584.9 / 1,009.1 / 2,102.0 µs, `GMDRSDecodeCT` measures 160.4 / 200.5 / 720.9 µs, and `RSDecodeCT` measures 13.5 / 15.5 / 36.5 µs.

### 2. ARM64 — AWS Graviton4 (c8g.4xlarge, Neoverse-V2, linux/arm64)

Single-goroutine latency in microseconds (µs/op, 0 allocs/op on pre-parsed and seed-based fixed-array paths):

| Operation | `purego` (µs) | `arm64` NEON + PMULL (µs) | Speedup (`arm64` vs `purego`) |
| :--- | ---: | ---: | :---: |
| **OHQC-1 KeyGen** | 492.3 | **134.9** | 3.7x |
| **OHQC-1 Encaps (`PublicKey1`)** | 955.6 | **251.9** | 3.8x |
| **OHQC-1 Encaps (raw pk bytes)** | 997.0 | **289.1** | 3.4x |
| **OHQC-1 Decaps (`ExpandedSecretKey1`)** | 3,111.8 | **677.6** | 4.6x |
| **OHQC-1 DecapsFromSeed** | 3,611.3 | **825.8** | 4.4x |
| **OHQC-3 KeyGen** | 1,285.1 | **245.5** | 5.2x |
| **OHQC-3 Encaps (`PublicKey3`)** | 2,539.5 | **481.8** | 5.3x |
| **OHQC-3 Encaps (raw pk bytes)** | 2,620.6 | **588.5** | 4.5x |
| **OHQC-3 Decaps (`ExpandedSecretKey3`)** | 6,139.2 | **1,153.6** | 5.3x |
| **OHQC-3 DecapsFromSeed** | 7,437.6 | **1,479.4** | 5.0x |
| **OHQC-5 KeyGen** | 2,743.0 | **402.4** | 6.8x |
| **OHQC-5 Encaps (`PublicKey5`)** | 5,467.0 | **844.4** | 6.5x |
| **OHQC-5 Encaps (raw pk bytes)** | 5,597.0 | **925.5** | 6.0x |
| **OHQC-5 Decaps (`ExpandedSecretKey5`)** | 19,113.9 | **2,585.5** | 7.4x |
| **OHQC-5 DecapsFromSeed** | 21,873.7 | **2,943.4** | 7.4x |
| `PolyMulMod` (OHQC-1 / 3 / 5) | 351.9 / 1,053.4 / 2,428.0 | **20.0 / 58.0 / 142.8** | 17.0x–18.1x |
| `FHT128Decode` (OHQC-1 / 3 / 5) | 51.5 / 70.4 / 112.9 | **5.1 / 7.2 / 11.6** | 9.7x–10.2x |
| `GMDRSDecodeCT` (OHQC-1 / 3 / 5) | 1,595.2 / 2,168.6 / 10,619.8 | **250.5 / 312.9 / 1,081.5** | 6.4x–9.8x |
| `RSDecodeCT` (OHQC-1 / 3 / 5) | 92.4 / 115.4 / 326.6 | **19.6 / 22.6 / 48.1** | 4.7x–6.8x |
| `ScatterSupport` (OHQC-1 / 3 / 5) | 6.46 / 12.91 / 14.46 | **3.88 / 7.52 / 8.28** | 1.7x |
| `OrigamiPermute512` (ns/op) | 433.6 ns | **208.5 ns** | 2.1x |

### 3. Comparison with Pure-FIPS 202 Companion (everanium/hqc)

`ohqc` (and C99 companion **[everanium/ohqc-c](https://github.com/everanium/ohqc-c)**) preserves the exact primitive prime ring degrees (17,669 / 35,851 / 57,637), concatenated Reed-Solomon + Dup_m-RM(1,7) code structure, five-tier SIMD dispatch architecture, and exact public-key, ciphertext, seed, and shared-secret byte lengths (0 extra wire bytes) of the pure-FIPS 202 companion library **[everanium/hqc](https://github.com/everanium/hqc)** (and C99 companion **[everanium/hqc-c](https://github.com/everanium/hqc-c)**), while hardening both the asymmetric quasi-cyclic code layer (elevated weights + Soft-Margin GMD-RS + 320-bit Floyd sampling) and the symmetric Fujisaki-Okamoto schedule:

| Dimension | Pure-FIPS 202 Companion (**[everanium/hqc](https://github.com/everanium/hqc)**) | Origami-Hardened (**[everanium/ohqc](https://github.com/everanium/ohqc)**) |
| :--- | :--- | :--- |
| **Ring Primes & Outer/Inner Codes** | GF(2)[X]/(X^n - 1), n in {17,669, 35,851, 57,637}, RS[46/56/90] + Dup_m-RM(1,7) | Identical prime ring degrees n in {17,669, 35,851, 57,637} and RS[46/56/90] + Dup_m-RM(1,7) codes |
| **Serialized Wire Sizes** | 2,241 / 4,433 B (Cat 1), 4,514 / 8,978 B (Cat 3), 7,237 / 14,421 B (Cat 5); 32 B seed & secret | Identical public-key, ciphertext, seed, coins, and shared-secret byte sizes (0 extra wire bytes) |
| **Hamming Weights & ISD Security** | (67 / 76, 76), (101 / 114, 114), (132 / 150, 150); KEM-min 135.0 / 202.3 / 263.9 MAGE-Stern b (76.2 / 110.6 / 142.2 KT17 quantum b) | Elevated (73 / 76, 76), (109 / 116, 116), (141 / 152, 152); KEM-min **144.3 / 214.7 / 277.7 MAGE-Stern b** (+9.3 / +12.4 / +13.8 b, 623x / 5,263x / 14,048x; **81.6 / 118.1 / 150.7 KT17 quantum b**, +5.4 / +7.5 / +8.6 b) |
| **Concatenated Decoder & Model-2 DFR** | Hard-decision FHT-128 (8-bit syndrome tie-break) + degree-delta BM-RS; Model-2 DFR 2^-127.9 / 2^-196.4 / 2^-257.0 | Coset-equivariant top-2 FHT-128 margins + 16 / 17 / 30 even errors-and-erasures Soft-Margin GMD-RS trials + exact concatenated Hamming distance selection; Certified Model-2 DFR **<= 2^-138.52 / <= 2^-204.57 / <= 2^-263.31** |
| **Fixed-Weight Support Sampler** | 192-bit division-free Robert Floyd + Knuth Batcher sort + hybrid CT scatter (TV <= 2^-171.53) | **320-bit** (40 B/coord) division-free Robert Floyd (`multiplyHigh320`) + Knuth Batcher sort + hybrid CT scatter (**per-vector TV <= 2^-299.61 < 2^-296**, joint 3-vector TV <= 2^-298.02) |
| **Execution Tiers & Hygiene** | `avx512`, `avx2`, `pclmul`, `arm64`, `purego`; 0 allocs/op pooled workspaces; full stack/SIMD/GPR zeroization | Identical five-tier SIMD dispatch, 0 allocs/op pooled workspaces, trailing-bit canonicality checks, and stack/SIMD/GPR zeroization |
| **Symmetric XOF / Hash Schedule** | Standalone FIPS 202 (SHA3-256, SHA3-512, and stateful single-stream SHAKE256) | `OrigamiDerive` dual-stream SHAKE256 XOR 16-round Origami-512 duplex-counter XOF/PRG |
| **Message Pre-Conditioning** | Direct message input to concatenated RS + Dup_m-RM(1,7) encoder | `OrigamiAONT` wide-block Feistel + `fold1d` bijection coupling all k message bytes with `pkDigest` and `salt` |
| **FO Re-Encryption Comparison** | Constant-time byte comparison over re-encrypted (u', v') | Per-decapsulation blinded dual accumulators (`OrigamiAcc` + `KeyedSHAKE256Acc`) |
| **Wire & KAT Interoperability** | Bit-identical across `hqc` and `hqc-c` | Distinct, non-interoperable wire format and KATs (bit-identical across `ohqc` and `ohqc-c`) |
| **i7-11700K `avx512` (Cat 1 / 3 / 5)** | KeyGen 31.6 / 69.2 / 131.2 µs; Encaps(`PublicKey`) 48.1 / 109.1 / 219.6 µs; Decaps 71.6 / 163.3 / 329.3 µs | KeyGen 53.0 / 101.1 / 175.4 µs; Encaps(`PublicKey`) 124.8 / 244.4 / 424.8 µs; Decaps 252.3 / 487.4 / 852.6 µs |
| **Graviton4 `arm64` (Cat 1 / 3 / 5)** | KeyGen 64.3 / 132.4 / 248.2 µs; Encaps(`PublicKey`) 92.4 / 203.9 / 412.0 µs; Decaps 166.3 / 347.2 / 686.8 µs | KeyGen 134.9 / 245.5 / 402.4 µs; Encaps(`PublicKey`) 251.9 / 481.8 / 844.4 µs; Decaps 677.6 / 1,153.6 / 2,585.5 µs |

---

## Security Scope & Physical Side-Channel Note

- **Asymmetric QCSD Hardening vs. Symmetric FO Hardening**: Elevated Hamming weights (73 / 76, 76; 109 / 116, 116; 141 / 152, 152) enabled by the coset-equivariant Soft-Margin GMD-RS decoder directly raise concrete quasi-cyclic syndrome-decoding (QCSD) Key-Recovery and KEM-minimum bit-security (+11.7 / +15.8 / +17.8 Key-Recovery bits and +9.3 / +12.4 / +13.8 overall KEM-minimum classical MAGE-Stern bits; +5.4 / +7.5 / +8.6 KT17 quantum gate bits at zero wire-byte overhead). Orthogonal to the asymmetric code layer, Origami-512, `OrigamiDerive`, `OrigamiAONT`, and the dual blinded ciphertext accumulators provide symmetric defense-in-depth, coupled XOF stream diversity, all-or-nothing pre-encoding diffusion, and constant-time software hardening inside the Fujisaki-Okamoto transform (whose QROM IND-CCA2 security reductions rest solely on SHAKE256).
- **Physical Power / EM Side Channels**: Constant-time software execution, Soft-Margin GMD-RS decoding, unmasked `OrigamiAONT`, and deterministic Fujisaki-Okamoto re-encryption (re-encoding and Reed-Solomon parity generation) defend against remote and co-resident software timing/cache observers, but do not by themselves defeat physical single-trace or multi-trace differential power/electromagnetic (DPA/EMA) attacks on HQC-family decoders and re-encryption pipelines (Ueno et al., TCHES 2022; Goy et al., TCHES 2024), which require hardware countermeasures or higher-order boolean masking.

---

## Cryptanalytic & Algebraic Verification Suite (`analysis/`)

[`analysis/README.md`](analysis/README.md) provides reproducible Python, Go, and C verification tools validating the security and algebraic claims of OHQC:
- **Certified Soft-Margin GMD-RS Model-2 DFR & Coset Equivariance**: Evaluates Strassen 1D total-order stochastic-dominance margin PMFs across all 97 (m = 3) and 161 (m = 5) exact uncoarsened Walsh-margin buckets, 5-contour boosted complex Cauchy contour integration with strict one-sided IEEE-754 tail cushion over Model-2 correlated error weights (Bitzer et al., EUROCRYPT 2026), global concatenated ML displacement union bounds (<= 2^-256.94 / 2^-293.12 / 2^-485.76), and machine-verified coset equivariance Decode(C(m) ⊕ e') = m ⊕ Decode(e'), certifying Model-2 DFR <= 2^-138.52 (OHQC-1), <= 2^-204.57 (OHQC-3), and <= 2^-263.31 (OHQC-5).
- **Classical & Quantum Information-Set Decoding (ISD) under Cyclic DOOM**: Evaluates Canto Torres-Sendrier sub-linear convergence, Prange, odd-asymmetric Dumer, 2-level and 3-level asymmetric BJMM, physical memory-routing latency models (O(1), log M, M^(1/3)), MAGE-Stern multilevel amortized Gaussian elimination (146.7 / 218.1 / 281.7 Key-Recovery bits; 144.3 / 214.7 / 277.7 KEM-minimum bits), and four-list KT17 quantum walks (81.6 / 118.1 / 150.7 quantum gate bits).
- **320-Bit Fixed-Point Sampler TV Bound & Knuth 0-1 Batcher Proof**: Proves exact rational single-vector total variation distance <= 2^-299.61 (< 2^-296; joint 3-vector TV <= 2^-298.02) for `multiplyHigh320` and exhaustively verifies non-power-of-two Batcher odd-even merge sort across all GMD-RS block counts and OHQC weights N in {46, 56, 73, 76, 90, 109, 116, 141, 152}.
- **Origami-512 Klimov-Shamir Cycle, 2-Adic Contraction & Reduced-Round / 16-Round Tropical DP Audit**: Verifies maximal single-cycle period 2^w of x + ((x * x) | c) when `(c & 5) == 5`, 64-step Hensel inversion, bit-reversal + `fold1d` 2-adic valuation dispersion, full diffusion by R = 2, and exact 255-state 16-round active S-unit / ADD64 lower bounds.
- **Cyclic Ring Karatsuba / Headroom Toom-3 & 300,000-Trial Dup-RM Equivariance Audit**: Confirms zero degree-overflow across full-degree dense polynomials in GF(2)[X]/(X^n - 1) and 100% coset equivariance of inner decoded bytes and top-2 soft margins across OHQC-1, OHQC-3, and OHQC-5.

---

## Reproduce

### 1. Run Complete Test Suite
```bash
# Run all unit tests, canonical KATs, tamper checks, and zeroization tests:
go test -v -count=1 ./...

# Run under the Go race detector:
go test -race -count=1 ./...

# Verify portable purego build and cross-architecture compilation:
go test -tags purego -v -count=1 ./...
GOARCH=386 go test -tags purego -c -o /tmp/ohqc_386.test .
GOARCH=s390x go test -tags purego -c -o /tmp/ohqc_s390x.test .
GOARCH=arm64 go vet ./...
rm -f /tmp/ohqc_386.test /tmp/ohqc_s390x.test
```

### 2. Test Specific Execution Tiers
Set `OHQC_FORCE_TIER` (or `OHQC_TIER`) to force a specific execution tier at startup:
```bash
OHQC_FORCE_TIER=purego go test -v -count=1 ./...
OHQC_FORCE_TIER=pclmul go test -v -count=1 ./...
OHQC_FORCE_TIER=avx2 go test -v -count=1 ./...
OHQC_FORCE_TIER=avx512 go test -v -count=1 ./...
OHQC_FORCE_TIER=arm64 go test -v -count=1 ./...
```

### 3. Run Benchmarks
```bash
# Auto-selected tier with allocation accounting:
go test -run=^none -bench=. -benchmem ./...

# Benchmark individual tiers:
OHQC_FORCE_TIER=purego go test -run=^none -bench=. -benchtime=500ms .
OHQC_FORCE_TIER=pclmul go test -run=^none -bench=. -benchtime=500ms .
OHQC_FORCE_TIER=avx2 go test -run=^none -bench=. -benchtime=500ms .
OHQC_FORCE_TIER=avx512 go test -run=^none -bench=. -benchtime=500ms .
OHQC_FORCE_TIER=arm64 go test -run=^none -bench=. -benchtime=500ms .
```

### 4. Run Cryptanalytic & Algebraic Verification Suite
```bash
python3 analysis/run.py list
python3 analysis/run.py all --quick
```

---

## Usage Example

```go
package main

import (
	"fmt"

	"github.com/everanium/ohqc"
)

func main() {
	// 0. Optional power-on Known-Answer Self-Test (CAST)
	if err := ohqc.SelfTest(); err != nil {
		panic(err)
	}
	fmt.Printf("Active tier: %s\n", ohqc.Tier())

	// 1. Strongly-typed OHQC-1 KeyGen, ParsePublicKey, Encaps, and pre-expanded Decaps
	pkBytes, dkSeed, err := ohqc.KeyGen1()
	if err != nil {
		panic(err)
	}
	sk := ohqc.ExpandSecretKey1(&dkSeed)
	defer sk.Close()
	ohqc.Zeroize(dkSeed[:])

	pk, err := ohqc.ParsePublicKey1(pkBytes[:])
	if err != nil {
		panic(err)
	}
	ct, ssSender, err := pk.Encaps()
	if err != nil {
		panic(err)
	}
	ssReceiver, err := sk.Decaps(ct[:])
	if err != nil {
		panic(err)
	}
	fmt.Printf("OHQC-1 shared secret match: %v (pk=%d B, ct=%d B)\n",
		ssSender == ssReceiver, len(pkBytes), len(ct))

	// 2. Scrub ephemeral shared secrets when finished
	ohqc.Zeroize(ssSender[:])
	ohqc.Zeroize(ssReceiver[:])
}
```

---

## References

1. **Hamming Quasi-Cyclic (HQC): A Code-Based Key Encapsulation Mechanism**
   Carlos Aguilar Melchor, Nicolas Aragon, Slim Bettaieb, Loic Bidoux, Olivier Blazy, Jean-Christophe Deneuville, Philippe Gaborit, Edoardo Persichetti, Gilles Zemor, Jurjen Bos.
   IEEE Transactions on Information Theory, vol. 64, no. 5, 2018, and NIST Post-Quantum Cryptography Standardization Selection (2025).

2. **Generalized Minimum Distance Decoding**
   G. David Forney Jr.
   IEEE Transactions on Information Theory, vol. 12, no. 2, pp. 125–131, 1966.

3. **HQC Beyond the Standard: Ciphertext Compression and Refined DFR Analysis**
   Sebastian Bitzer, Jean-Christophe Deneuville, Emma Munisamy, Bharath Purtipli, Stefan Ritterhoff, Antonia Wachter-Zeh.
   Advances in Cryptology — EUROCRYPT 2026, Springer LNCS, 2026, [IACR ePrint 2025/2259](https://eprint.iacr.org/2025/2259).

4. **Multilevel Amortized Gaussian Elimination in Information-Set Decoding: Applications to HQC and PCG**
   Kevin Carrier, Valerian Hatey, Laura Luzzi, Jean-Pierre Tillich.
   IACR Cryptology ePrint Archive, Report 2026/1498, 2026, [IACR ePrint 2026/1498](https://eprint.iacr.org/2026/1498).

5. **Cryptographic Applications of T-Functions**
   Alexander Klimov, Adi Shamir.
   Selected Areas in Cryptography (SAC 2003), LNCS vol. 3006, pp. 248–261, Springer, 2004.

6. **A Modular Analysis of the Fujisaki-Okamoto Transformation**
   Dennis Hofheinz, Kathrin Hovelmanns, Eike Kiltz.
   Theory of Cryptography Conference (TCC 2017), Part I, LNCS vol. 10677, pp. 341–371, [IACR ePrint 2017/604](https://eprint.iacr.org/2017/604).

7. **SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions**
   National Institute of Standards and Technology (NIST).
   Federal Information Processing Standards Publication 202 (FIPS 202), August 2015, [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202).

8. **Practical Message-Recovery Attacks on Round 3 HQC and Exhaustive Side-Channel Analyses on FO Re-Encryption**
   Rei Ueno, Keita Xagawa, Yutaro Tanaka, Akira Ito, Junko Takahashi, Naofumi Homma.
   IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES 2022), Issue 1, pp. 264–298; and Guillaume Goy, Philippe Gaborit, Julien Maillard, Antoine Loiseau, TCHES 2024.

---

## Release Verification

Release tags, commits, and `SHA256SUMS` manifests (`SHA256SUMS.sig`) are signed with the project Ed25519 signing key:

- **Public key:** `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNXVn74pDakH4cj6+Qk5uDVFASGfPL4XdDihoeOlp/F andrew@encloud.blue`
- **Fingerprint:** `SHA256:Fo2/bsjgnGr4KtJZgr83Q4NE/ZGeY7dTOx7vzukqvAo`

```sh
printf 'andrew@encloud.blue ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNXVn74pDakH4cj6+Qk5uDVFASGfPL4XdDihoeOlp/F\n' > /tmp/ohqc-allowed-signers
git -c gpg.ssh.allowedSignersFile=/tmp/ohqc-allowed-signers verify-tag <tag>
ssh-keygen -Y verify -f /tmp/ohqc-allowed-signers -I andrew@encloud.blue -n file -s SHA256SUMS.sig < SHA256SUMS
sha256sum --check SHA256SUMS
```

---

## License

Dual-licensed under either:
- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

Copyright (c) 2026 Andrey Kuvshinov.
