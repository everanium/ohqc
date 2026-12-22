## OHQC: Origami-Hardened Hamming Quasi-Cyclic Post-Quantum KEM (OHQC-1, OHQC-3, OHQC-5) Go + Assembly Reference Library

Go + Assembly reference implementation of the **OHQC** post-quantum key encapsulation mechanism across NIST Security Categories 1, 3, and 5 (**OHQC-1**, **OHQC-3**, **OHQC-5**), combining Quasi-Cyclic syndrome decoding over GF(2)[X]/(X^n - 1) (ord_n(2) = n - 1) with the 512-bit **Origami-512** 2-adic Klimov-Shamir + reflection + ARX permutation:
1. **OHQC-1, OHQC-3, OHQC-5 (IND-CCA2 Post-Quantum KEM)**: Concatenated Reed-Solomon + duplicated RM(1,7) codes with Model 2 decryption failure rates 2^-127.9 (OHQC-1), 2^-196.4 (OHQC-3), and 2^-257.0 (OHQC-5), strict public-key and ciphertext canonicality enforcement, and constant-time implicit rejection.
2. **Origami-512 & `OrigamiDerive` Dual-Stream Symmetric Layer**: 16-round 512-bit invertible permutation combining single-cycle 2-adic `tstep64(x) = x + ((x * x) | c)` (`(c & 5) == 5`), 64-bit bit-reversal, involutive fold1d and pair-hyperplane-crease reflections, and 3-stage 8-lane ARX butterflies, XOR-combined with domain-separated SHAKE256 (FIPS 202).
3. **Origami-AONT Wide-Block Pre-Conditioning & Dual Blinded FO Verification**: Keyed Feistel + fold1d all-or-nothing bijection over 128-bit (OHQC-1), 192-bit (OHQC-3), and 256-bit (OHQC-5) message payloads, paired with unconditional Fujisaki-Okamoto re-encryption and dual blinded ciphertext accumulators (Origami-512 + SHAKE256) hardened against partial-codeword and side-channel distinguishers.

Companion C99 + Assembly reference library: **[everanium/ohqc-c](https://github.com/everanium/ohqc-c)**. Pure-FIPS 202 companion libraries: **[everanium/hqc](https://github.com/everanium/hqc)** (Go) and **[everanium/hqc-c](https://github.com/everanium/hqc-c)** (C99).

[![Go Reference](https://pkg.go.dev/badge/github.com/everanium/ohqc.svg)](https://pkg.go.dev/github.com/everanium/ohqc)
[![golangci-lint](https://img.shields.io/badge/golangci--lint-passing-green)](https://golangci-lint.run)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](https://github.com/everanium/ohqc)
[![License: Apache-2.0 / MIT](https://img.shields.io/badge/License-Apache_2.0_OR_MIT-blue.svg)](#license)

---

## Overview

`ohqc` instantiates the Hamming Quasi-Cyclic (HQC) code-based KEM paradigm ([Aguilar Melchor et al., IEEE Trans. Inf. Theory 2018](https://doi.org/10.1109/TIT.2018.2804444)) over primitive prime degrees n (2 primitive modulo n, so X^n - 1 = (X - 1) * Phi_n(X) over GF(2)) with four defense-in-depth structural layers:

- **Overflow-Safe Binary Polynomial Arithmetic in GF(2)[X]/(X^n - 1)**: Hierarchical 3-way and 2-way Karatsuba decomposition (288 = 3 * 3 * 32 words for OHQC-1, 576 = 2 * 288 words for OHQC-3, 960 = 3 * 320 words for OHQC-5) achieves zero intermediate degree growth and zero (1 + X) divisions, followed by single-pass cyclic folding modulo X^n - 1.
- **Division-Free 192-Bit Constant-Time Fixed-Weight Sampling**: Samples fixed-weight support sets (omega, omega_r, omega_e) via constant-time Robert Floyd sampling driven by 192-bit fixed-point `floor(U_k * bound / 2^192)` (three 64x64->128 multiplies, zero hardware DIV instructions), division-free Knuth Batcher odd-even mergesort sized to omega, constant-shift `ctSingleBit64` mask generation, and hybrid microarchitectural Step 3 constant-time word scatter: on `purego` and `arm64` NEON, sorted `(wIdx, bitMask)` pairs route through a 9/10-stage (`512`/`1024`-slot) coalesced monotone Nassimi-Sahni butterfly routing network (backward adjacent-word coalescing, LSB-first barrel stream compaction, and MSB-to-LSB butterfly expansion with `O(omega)` upper-half pruning when `half >= omega`); on `x86-64` SIMD tiers (`avx512` 16-word `Loop16`, `avx2` 8-word `Loop8`, `pclmul` 4-word `Loop4`), Step 3 executes 100% register-resident inside `ZMM`/`YMM`/`XMM` accumulators, avoiding 12–16 KiB L1D scratch-buffer allocation, store-to-load forwarding traffic, and buffer-zeroization overhead while preserving bit-identical output across all tiers.
- **Constant-Time Concatenated RS + Dup_m-RM(1,7) Decoding**: Decodes duplicated first-order Reed-Muller blocks via 7-stage 128-point Fast Hadamard Transforms (FHT-128) with branchless 8-bit information-set syndrome tie-breaking, followed by branchless Berlekamp-Massey key-equation solving, Chien root search, Forney error evaluation, and full syndrome re-verification over GF(2^8) = GF(2)[z] / (z^8 + z^4 + z^3 + z + 1) (`0x11B`, primitive element alpha = `0x03`).
- **Origami-512 Dual-Stream PRF, Origami-AONT, and Blinded FO Equality**: Every symmetric expansion in `OrigamiDerive` XORs an independent SHAKE256 stream with a 256-bit rate Origami-512 duplex-counter stream; `OrigamiAONT` couples all k message bytes across `PK_digest` and `salt` prior to RS + RM encoding; and `Decaps` unconditionally re-encrypts the candidate message and compares (u, v) against (u', v') through per-decapsulation blinded Origami-512 and SHAKE256 accumulators.
- **Zero External Crypto Heap Escapes & Full Register/Stack Hygiene**: Includes an internal zero-allocation value-struct Keccak-f[1600] / SHAKE256 sponge (`go.mod` depends solely on `golang.org/x/sys`), pooled scratch arenas (0 allocs/op steady-state across `KeyGenDerand{1,3,5}`, `PublicKey{1,3,5}.EncapsDerand`, `ExpandedSecretKey{1,3,5}.Decaps`, and `DecapsFromSeed{1,3,5}`), concurrency-safe `ExpandedSecretKey.Close()`, and verified stack/register scrubbing across all tiers.

---

## Public API

**See [`API.md`](API.md) for the complete function-by-function specification, exact Go signatures, type definitions, error values, and parameter sizes.**

| Category | Exported Symbols | Key / Seed | Ciphertext / State | Summary |
| :--- | :--- | :---: | :---: | :--- |
| **[Constants & Sizes](API.md#1-types-and-constants)** | `Version{,Major,Minor,Patch}`, `SecretKeySeedSize`, `SharedSecretSize`, `SaltSize`, `OHQC{1,3,5}{PublicKey,Ciphertext,Coins,Message}Size` | 32–7,237 B | 4,433–14,421 B | Semantic version constants and exact byte-length constants for OHQC-1, OHQC-3, and OHQC-5 |
| **[Tier Types & Dispatch](API.md#2-runtime-dispatch-self-test-and-memory-zeroization)** | `TierID`, `TierAuto`, `TierPureGo`, `TierPCLMUL`, `TierAVX2`, `TierAVX512`, `TierARM64`, `TierARMCrypto`, `Tier`, `TierCode`, `AvailableTiers`, `SetTier`, `SetTierCode`, `UseHardwareAcceleration`, `SelfTest`, `Zeroize` | — | — | Runtime ISA tier introspection/override (`OHQC_FORCE_TIER` / `OHQC_TIER`), CAST `SelfTest`, and DSE-safe `Zeroize` |
| **[Typed KEM (OHQC-1/3/5)](API.md#3-strongly-typed-kem-api-ohqc-1-ohqc-3-ohqc-5)** | `PublicKey{1,3,5}`, `ExpandedSecretKey{1,3,5}`, `KeyGen{1,3,5}`, `KeyGenDerand{1,3,5}`, `ParsePublicKey{1,3,5}`, `ExpandSecretKey{1,3,5}`, `DecapsFromSeed{1,3,5}` | 32–7,237 B | 4,433–14,421 B | Compile-time sized KEM types and zero-allocation `Encaps*` / `Decaps*` methods with `Close()` zeroization |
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
| Secret key support weight omega (x, y) | 67 | 101 | 132 |
| Encryption weights omega_r (r1, r2) / omega_e (e) | 76 / 76 | 114 / 114 | 150 / 150 |
| Outer Reed-Solomon [n1, k, 2*delta + 1] over GF(2^8) | [46, 16, 31] (delta = 15) | [56, 24, 33] (delta = 16) | [90, 32, 59] (delta = 29) |
| Inner Dup_m-RM(1,7) multiplicity m_dup (n2 bits) | 3 (384 b) | 5 (640 b) | 5 (640 b) |
| Truncated v words vWords = W - 1 (vBytes) | 276 (2,208 B) | 560 (4,480 B) | 900 (7,200 B) |
| **Public Key Size** (`seed_pk [32] \|\| s [UBytes]`) | **2,241 B** | **4,514 B** | **7,237 B** |
| **Ciphertext Size** (`u [UBytes] \|\| v [vBytes] \|\| salt [16]`) | **4,433 B** | **8,978 B** | **14,421 B** |
| **Secret Key Seed / Shared Secret / Coins** | 32 B / 32 B / 32 B | 32 B / 32 B / 40 B | 32 B / 32 B / 48 B |
| Model 2 Decryption Failure Rate log2(DFR) | **-127.9** (< 2^-127) | **-196.4** (< 2^-192) | **-257.0** (< 2^-256) |

---

### 2. Origami-512 Permutation, `OrigamiDerive`, and Origami-AONT

1. **`OrigamiPermute512` & `OrigamiPermute512Inv` (16 Rounds, 512-Bit State `st[0..7]`)**:
   Each round r (0 <= r < 16) applies four invertible layers across the eight 64-bit lanes:
   - **2-Adic Single-Cycle T-Function & Bit-Reversal**: XORs `roundConst[8*r + i]`, applies the Klimov-Shamir single-cycle 2-adic map `tstep64(x, c) = (x + ((x * x) | c)) mod 2^64` where `(c & 5) == 5` (inverted in `OrigamiPermute512Inv` via 64-step 2-adic Hensel lifting), reverses all 64 bits (`bits.Reverse64` breaking 2-adic valuation monotonicity between high and low bit positions), rotates left by `laneRot[i]`, and applies the involutive threshold reflection `fold1d(x, tau1D[8*r + i])`.
   - **Pairwise Hyperplane Crease**: Applies the involutive conditional swap (a, b) -> (b, a) iff (a + b) mod 2^64 < `tauPair[r]` across adjacent lane pairs (0,1), (2,3), (4,5), (6,7).
   - **3-Stage 8-Lane ARX Butterfly**: Mixes stride-1, stride-2, and stride-4 lane pairs via modular addition and XOR-rotations ({13, 29, 41, 53}, {17, 31, 47, 59}, {19, 37, 43, 61}).
2. **`OrigamiDerive` Dual-Stream Hybrid PRG**:
   Encodes `(domainTag, seed, ctx)` into a canonical length-prefixed transcript and XORs `SHAKE256("OHQC-v1-SHAKE" || transcript)` with a 256-bit rate Origami-512 duplex-sponge + bit-reversed counter stream (`blk[4] ^= ctr`, `blk[5] ^= bitrev64(ctr)`), ensuring pseudorandom security holds whenever either Keccak-f[1600] or Origami-512 behaves as an ideal permutation.
3. **Origami-AONT Wide-Block Bijection**:
   Derives `(K[0..3], M[0..3])` from `SHAKE256("OHQC-v1-AONT" || paramTag || pkDigest || salt)` and transforms the k-byte message (2, 3, or 4 64-bit words) through an 8-round (16 B / 32 B) or 12-round (24 B) balanced/type-1 Feistel network keyed by `OrigamiPermute512` with alternating modular addition and XOR round couplings, terminated by masked fold1d reflections. Flipping any bit of the decoded RS payload diffuses across all k message bytes prior to `G(m, pkDigest, salt)` derivation.
4. **Strict Canonicality & Dual Blinded FO Verification**:
   - `ParsePublicKey*` rejects any public key whose trailing byte has non-zero bits in `unusedMask` (`0xFF << (n & 7)`).
   - `Decaps*` checks `canonOk` on `uRaw`, decodes `w = v ^ (y * u mod (X^n - 1))` in constant time, unconditionally re-encrypts `(u', v')`, derives per-ciphertext blinding keys `(rho_orig, rho_keccak)` from `(blind_seed, H(ct))`, compares `OrigamiAcc(u, v) == OrigamiAcc(u', v')` and `KeyedSHAKE256Acc(u, v) == KeyedSHAKE256Acc(u', v')` in constant time, and blends `k_real` vs `k_rej` via branchless bitmasks.

---

## Hardware Acceleration

At package initialization, `ohqc` probes CPU capabilities (`cpu_amd64.go`, `cpu_arm64.go`) and selects the highest supported tier:

| Tier | Architectures | Required ISA Extensions | Accelerated Hot Paths |
| :--- | :--- | :--- | :--- |
| **`avx512`** | Intel Ice Lake+, AMD Zen 4+ | AVX-512F/BW/DQ/VL + VPCLMULQDQ + GFNI | 8-way transposed ZMM `OrigamiDerive` counter squeeze + batched absorb + immediate-shuffle ZMM Origami-512, 512-bit ZMM `VPCLMULQDQ` batched 8x8 Karatsuba polynomial leaves, GFNI (`VGF2P8MULB` / `VGF2P8AFFINEINVQB`) RS codecs, 16-word register-resident ZMM support scatter, FHT-128, and `VPTERNLOGQ` Keccak-f[1600] |
| **`avx2`** | Intel Haswell+, AMD Zen 1+ | AVX + AVX2 + BMI1 + SSE4.1 + PCLMULQDQ | 4-way transposed YMM `OrigamiDerive` counter squeeze + batched absorb + YMM Origami-512, pure-YMM `VPCLMULQDQ` / `PCLMULQDQ` batched 4x4 polynomial leaves, vectorized GFNI / `VPSHUFB` GF(2^8) RS codecs, 8-word register-resident YMM support scatter, FHT-128, and 64-bit BMI1 `ANDNQ` Keccak-f[1600] |
| **`pclmul`** | Intel Westmere+, AMD Bulldozer+ | SSE4.1 + PCLMULQDQ | 128-bit XMM `PCLMULQDQ` batched 2x2 polynomial leaves, vectorized `PSHUFB` GF(2^8) RS codecs, SSE4.1 FHT-128 and 4-word register-resident XMM support scatter, batched 64-bit GPR Origami-512, and 64-bit GPR Keccak-f[1600] |
| **`arm64`** | Apple Silicon, AWS Graviton, ARMv8-A+ | NEON (ASIMD) + PMULL (FEAT_PMULL) | 128-bit NEON `PMULL` / `PMULL2` batched 2x2 polynomial leaves, 64-bit GPR `RBIT` Origami-512 (batched absorb & counter squeeze), 64-bit GPR Keccak-f[1600], and NEON `VTBL` GF(2^8) RS codecs, FHT-128, and 9/10-stage coalesced monotone butterfly support scatter |
| **`purego`** | All architectures (386, s390x, riscv64, wasm, ...) | Portable 64-bit Go | Constant-time stride-5 non-carrying `clmul64CT` + hierarchical Karatsuba, division-free 192-bit Floyd sampler with Knuth Batcher sort and 9/10-stage coalesced monotone butterfly support scatter, branchless FHT-128 & BM/Chien-Forney RS decoder |

> **Register and stack zeroization:** Hardware assembly routines run with 0-byte stack frames (`NOSPLIT`) and scrub all touched SIMD vector registers (`PXOR` / `VPXOR` / `VPXORD`, executing `VZEROUPPER` strictly after vector register zeroing on x86-64; `VEOR` on `V0..V31` on arm64) and scratch general-purpose registers before `RET`. Portable Go kernels execute inside `//go:noinline` body functions followed by sibling stack-frame and GPR scrubbers (`wipeKernelStack`, `wipeSoftwareStack`), while pooled scratch arenas (`kemScratch`, `polyMulScratch`, `amd64PolyArena`, `arm64PolyArena`) scrub active ranges before returning to `sync.Pool`. Verified by `TestFusedKernelsLeaveNoSecretInFrame` (`ohqc_zeroize*_test.go`).

---

## Benchmarks

### 1. x86-64 — Intel Core i7-11700K (Rocket Lake, 3.60 GHz, linux/amd64)

Single-goroutine latency in microseconds (µs/op, 0 allocs/op across `KeyGenDerand*`, `PublicKey*.EncapsDerand`, `ExpandedSecretKey*.Decaps`, and `DecapsFromSeed*`):

| Operation | `purego` (µs) | `pclmul` (µs) | `avx2` (µs) | `avx512` (µs) | Speedup (`avx512` vs `purego`) |
| :--- | ---: | ---: | ---: | ---: | :---: |
| **OHQC-1 KeyGen** | 442.9 | 114.9 | 64.1 | **42.7** | 10.4x |
| **OHQC-1 Encaps (`PublicKey1`)** | 876.0 | 229.9 | 148.4 | **109.3** | 8.0x |
| **OHQC-1 Encaps (raw pk bytes)** | 950.7 | 271.3 | 172.6 | **126.5** | 7.5x |
| **OHQC-1 Decaps (`ExpandedSecretKey1`)** | 1,521.2 | 430.3 | 286.0 | **215.2** | 7.1x |
| **OHQC-1 DecapsFromSeed** | 1,971.3 | 558.3 | 355.2 | **262.9** | 7.5x |
| **OHQC-3 KeyGen** | 1,153.2 | 226.7 | 128.5 | **84.7** | 13.6x |
| **OHQC-3 Encaps (`PublicKey3`)** | 2,307.1 | 453.8 | 305.2 | **227.5** | 10.1x |
| **OHQC-3 Encaps (raw pk bytes)** | 2,446.7 | 535.0 | 355.4 | **256.7** | 9.5x |
| **OHQC-3 Decaps (`ExpandedSecretKey3`)** | 3,868.6 | 854.8 | 583.7 | **441.9** | 8.8x |
| **OHQC-3 DecapsFromSeed** | 4,992.2 | 1,097.6 | 735.0 | **537.0** | 9.3x |
| **OHQC-5 KeyGen** | 2,473.8 | 391.6 | 234.2 | **152.6** | 16.2x |
| **OHQC-5 Encaps (`PublicKey5`)** | 4,942.6 | 795.5 | 546.3 | **392.7** | 12.6x |
| **OHQC-5 Encaps (raw pk bytes)** | 5,124.3 | 923.4 | 627.0 | **439.3** | 11.7x |
| **OHQC-5 Decaps (`ExpandedSecretKey5`)** | 8,133.1 | 1,505.8 | 1,023.1 | **757.4** | 10.7x |
| **OHQC-5 DecapsFromSeed** | 10,651.2 | 1,901.0 | 1,276.7 | **931.0** | 11.4x |
| `PolyMulMod` (OHQC-1 / 3 / 5) | 312.3 / 944.4 / 2,150.3 | 17.4 / 51.9 / 128.9 | 13.7 / 40.6 / 100.9 | **9.3 / 27.0 / 67.7** | 31.8x–35.0x |
| `FHT128Decode` (OHQC-1 / 3 / 5) | 47.6 / 69.3 / 111.4 | 5.7 / 8.0 / 12.8 | 1.8 / 2.4 / 3.8 | **1.3 / 1.7 / 2.7** | 36.6x–41.3x |
| `RSDecodeCT` (OHQC-1 / 3 / 5) | 76.7 / 96.0 / 273.0 | 14.0 / 16.1 / 37.2 | 0.67 / 0.72 / 1.20 | **0.74 / 0.78 / 1.31** | 103.6x–208.4x |
| `ScatterSupport` (OHQC-1 / 3 / 5) | 6.57 / 13.13 / 14.47 | 4.07 / 12.07 / 25.28 | 2.04 / 5.97 / 12.53 | **1.23 / 3.67 / 7.58** | 1.9x–5.3x |
| `OrigamiPermute512` (ns/op) | 533.7 ns | 349.3 ns | 225.6 ns | **186.1 ns** | 2.9x |

### 2. ARM64 — AWS Graviton4 (c8g.4xlarge, Neoverse-V2, linux/arm64)

Single-goroutine latency in microseconds (µs/op, 0 allocs/op on pre-parsed and seed-based fixed-array paths):

| Operation | `purego` (µs) | `arm64` NEON + PMULL (µs) | Speedup (`arm64` vs `purego`) |
| :--- | ---: | ---: | :---: |
| **OHQC-1 KeyGen** | 454.0 | **103.0** | 4.4x |
| **OHQC-1 Encaps (`PublicKey1`)** | 904.5 | **209.5** | 4.3x |
| **OHQC-1 Encaps (raw pk bytes)** | 946.1 | **246.9** | 3.8x |
| **OHQC-1 Decaps (`ExpandedSecretKey1`)** | 1,550.5 | **429.1** | 3.6x |
| **OHQC-1 DecapsFromSeed** | 2,011.7 | **545.1** | 3.7x |
| **OHQC-3 KeyGen** | 1,228.1 | **197.8** | 6.2x |
| **OHQC-3 Encaps (`PublicKey3`)** | 2,461.2 | **414.5** | 5.9x |
| **OHQC-3 Encaps (raw pk bytes)** | 2,539.8 | **516.6** | 4.9x |
| **OHQC-3 Decaps (`ExpandedSecretKey3`)** | 3,998.7 | **842.5** | 4.7x |
| **OHQC-3 DecapsFromSeed** | 5,242.1 | **1,016.4** | 5.2x |
| **OHQC-5 KeyGen** | 2,670.5 | **340.6** | 7.8x |
| **OHQC-5 Encaps (`PublicKey5`)** | 5,365.8 | **748.2** | 7.2x |
| **OHQC-5 Encaps (raw pk bytes)** | 5,491.8 | **835.6** | 6.6x |
| **OHQC-5 Decaps (`ExpandedSecretKey5`)** | 8,703.2 | **1,379.7** | 6.3x |
| **OHQC-5 DecapsFromSeed** | 11,392.9 | **1,828.5** | 6.2x |
| `PolyMulMod` (OHQC-1 / 3 / 5) | 351.0 / 1,053.2 / 2,427.5 | **19.5 / 56.8 / 139.9** | 17.4x–18.5x |
| `FHT128Decode` (OHQC-1 / 3 / 5) | 45.0 / 62.3 / 100.0 | **4.4 / 6.3 / 10.2** | 9.8x–10.2x |
| `RSDecodeCT` (OHQC-1 / 3 / 5) | 92.4 / 115.5 / 326.9 | **19.6 / 22.6 / 48.3** | 4.7x–6.8x |
| `ScatterSupport` (OHQC-1 / 3 / 5) | 6.43 / 12.81 / 14.36 | **3.83 / 7.21 / 8.58** | 1.7x–1.8x |
| `OrigamiPermute512` (ns/op) | 433.9 ns | **208.2 ns** | 2.1x |

### 3. Comparison with Pure-FIPS 202 Companion (everanium/hqc)

`ohqc` (and C99 companion **[everanium/ohqc-c](https://github.com/everanium/ohqc-c)**) shares its algebraic ring, concatenated code, constant-time support sampler, SIMD dispatch architecture, and exact byte lengths with the pure-FIPS 202 companion library **[everanium/hqc](https://github.com/everanium/hqc)** (and C99 companion **[everanium/hqc-c](https://github.com/everanium/hqc-c)**), while replacing standalone FIPS 202 symmetric derivations with the dual-stream Origami-512 / SHAKE256 schedule and wide-block AONT layer:

| Dimension | Pure-FIPS 202 Companion (**[everanium/hqc](https://github.com/everanium/hqc)**) | Origami-Hardened (**[everanium/ohqc](https://github.com/everanium/ohqc)**) |
| :--- | :--- | :--- |
| **Ring & Code Parameters** | GF(2)[X]/(X^n - 1), n in {17,669, 35,851, 57,637}, RS[46/56/90] + Dup_m-RM(1,7) | Identical ring degrees, weights (omega, omega_r, omega_e), RS + Dup_m-RM(1,7) codes, and Model 2 DFR |
| **Serialized Wire Sizes** | 2,241 / 4,433 B (Cat 1), 4,514 / 8,978 B (Cat 3), 7,237 / 14,421 B (Cat 5); 32 B seed & secret | Identical public-key, ciphertext, seed, coins, and shared-secret byte sizes |
| **Decoding, Canonicality & Sampling** | LSB-first {+1, -1} FHT-128 with 8-bit syndrome tie-break; trailing-bit check on `ek_KEM` & `u`; 192-bit division-free Robert Floyd + Knuth Batcher sort + hybrid CT scatter (9/10-stage coalesced butterfly on `purego`/`arm64`; register-resident ZMM/YMM/XMM on `x86-64`) | Identical LSB-first FHT-128 tie-breaking, trailing-bit canonicality checks, and 192-bit division-free Floyd + Knuth Batcher + hybrid CT scatter |
| **Execution Tiers & Hygiene** | `avx512`, `avx2`, `pclmul`, `arm64`, `purego`; 0 allocs/op pooled workspaces; full stack/SIMD/GPR zeroization | Identical five-tier SIMD dispatch, 0 allocs/op pooled workspaces, and stack/SIMD/GPR zeroization |
| **Symmetric XOF / Hash Schedule** | Standalone FIPS 202 (SHA3-256, SHA3-512, and stateful single-stream SHAKE256) | `OrigamiDerive` dual-stream SHAKE256 XOR 16-round Origami-512 duplex-counter XOF/PRG |
| **Message Pre-Conditioning** | Direct message input to concatenated RS + Dup_m-RM(1,7) encoder | `OrigamiAONT` wide-block Feistel + fold1d bijection coupling all k message bytes with `PK_digest` and `salt` |
| **FO Re-Encryption Comparison** | Constant-time byte comparison over re-encrypted `(u', v')` | Per-decapsulation blinded dual accumulators (`OrigamiAcc` + `KeyedSHAKE256Acc`) |
| **Wire & KAT Interoperability** | Bit-identical across `hqc` and `hqc-c` | Distinct, non-interoperable wire format and KATs (bit-identical across `ohqc` and `ohqc-c`) |
| **i7-11700K `avx512` (Cat 1 / 3 / 5)** | KeyGen 31.6 / 69.2 / 131.2 µs; Encaps(`PublicKey`) 48.1 / 109.1 / 219.6 µs; Decaps 71.6 / 163.3 / 329.3 µs | KeyGen 42.7 / 84.7 / 152.6 µs; Encaps(`PublicKey`) 109.3 / 227.5 / 392.7 µs; Decaps 215.2 / 441.9 / 757.4 µs |
| **Graviton4 `arm64` (Cat 1 / 3 / 5)** | KeyGen 64.3 / 132.4 / 248.2 µs; Encaps(`PublicKey`) 92.4 / 203.9 / 412.0 µs; Decaps 166.3 / 347.2 / 686.8 µs | KeyGen 103.0 / 197.8 / 340.6 µs; Encaps(`PublicKey`) 209.5 / 414.5 / 748.2 µs; Decaps 429.1 / 842.5 / 1,379.7 µs |

---

## Security Scope & Physical Side-Channel Note

- **QCSD Bit-Security vs. Symmetric Hardening**: Origami-512, `OrigamiDerive`, `OrigamiAONT`, and the dual blinded ciphertext accumulators provide symmetric defense-in-depth, coupled XOF stream diversity, all-or-nothing pre-encoding diffusion, and constant-time software hardening inside the Fujisaki-Okamoto transform without increasing quasi-cyclic syndrome-decoding (QCSD) bit-security (pk -> sk), which is governed strictly by (n, omega, omega_r, omega_e).
- **Physical Power / EM Side Channels**: Constant-time software execution, unmasked `OrigamiAONT`, and deterministic Fujisaki-Okamoto re-encryption (re-encoding and Reed-Solomon parity generation) defend against remote and co-resident software timing/cache observers, but do not by themselves defeat physical single-trace or multi-trace differential power/electromagnetic (DPA/EMA) attacks on HQC-family decoders and re-encryption pipelines (Ueno et al., TCHES 2022; Goy et al., TCHES 2024), which require hardware countermeasures or higher-order boolean masking.

---

## Cryptanalytic & Algebraic Verification Suite (`analysis/`)

[`analysis/README.md`](analysis/README.md) provides reproducible Python, Go, and C verification tools validating the security and algebraic claims of OHQC:
- **Model 2 Decryption Failure Rate (DFR)**: Convolves exact binomial/hypergeometric error weights through duplicated RM(1,7) and outer [n1, k, 2*delta + 1] Reed-Solomon decoding (2^-127.9 for OHQC-1, 2^-196.4 for OHQC-3, 2^-257.0 for OHQC-5).
- **Information-Set Decoding (ISD) Work Factors**: Evaluates Prange, Stern/Dumer, BJMM, May-Ozerov, MAGE-Stern, KT17 quantum walks, and Canto-Torres/Sendrier quasi-cyclic DOOM bounds on balanced (x, y) (distinguishing proven sqrt(n) ExD syndrome-shift speedup — 141.3 / 208.9 / 270.6 bits BJMM-ExD, 136.3 / 203.3 / 264.8 bits BJMM-Asym ExD, 135.0 / 202.3 / 263.9 bits MAGE-Stern ExD — and conservative -log2(n) CnD bounds at 128.6 / 194.9 / 255.9 bits, vs full-cost joint ciphertext (r1, r2, e) at M = 1).
- **Klimov-Shamir Single-Cycle & 2-Adic Valuation Mixing**: Verifies maximal single-cycle period 2^k of x + ((x^2) | c) when `(c & 5) == 5` and empirical bit-reversal + fold1d 2-adic valuation dispersion (Delta v_2).
- **Polynomial Multiplication Overflow Audit**: Confirms zero degree-overflow across full-degree dense polynomials in GF(2)[X]/(X^n - 1) across OHQC-1, OHQC-3, and OHQC-5.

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
   *IEEE Transactions on Information Theory*, vol. 64, no. 5, 2018, and NIST Post-Quantum Cryptography Standardization Selection (2025).

2. **Cryptographic Applications of T-Functions**
   Alexander Klimov, Adi Shamir.
   *Selected Areas in Cryptography (SAC 2003)*, LNCS vol. 3006, pp. 248–261, Springer, 2004.

3. **A Modular Analysis of the Fujisaki-Okamoto Transformation**
   Dennis Hofheinz, Kathrin Hovelmanns, Eike Kiltz.
   *Theory of Cryptography Conference (TCC 2017)*, Part I, LNCS vol. 10677, pp. 341–371, [IACR ePrint 2017/604](https://eprint.iacr.org/2017/604).

4. **SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions**
   National Institute of Standards and Technology (NIST).
   *Federal Information Processing Standards Publication 202 (FIPS 202)*, August 2015, [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202).

5. **Practical Message-Recovery Attacks on Round 3 HQC and Exhaustive Side-Channel Analyses on FO Re-Encryption**
   Rei Ueno, Keita Xagawa, Yutaro Tanaka, Akira Ito, Junko Takahashi, Naofumi Homma.
   *IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES 2022)*, Issue 1, pp. 264–298; and Guillaume Goy, Philippe Gaborit, Julien Maillard, Antoine Loiseau, *TCHES 2024*.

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
