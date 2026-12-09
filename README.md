## OHQC: Origami-Hardened Hamming Quasi-Cyclic Post-Quantum KEM (`OHQC-1`, `OHQC-3`, `OHQC-5`) Go + Assembly Reference Library

Go + Assembly reference implementation of the **OHQC** post-quantum key encapsulation mechanism across NIST Security Categories 1, 3, and 5 (**`OHQC-1`**, **`OHQC-3`**, **`OHQC-5`**), combining Quasi-Cyclic syndrome decoding over `GF(2)[X]/(X^n - 1)` (`ord_n(2) = n - 1`) with the 512-bit **`Origami-512`** 2-adic Klimov-Shamir + reflection + ARX permutation:
1. **`OHQC-1`, `OHQC-3`, `OHQC-5` (`IND-CCA2` Post-Quantum KEM)**: Concatenated Reed-Solomon + duplicated `RM(1,7)` codes with Model 2 decryption failure rates `2^-127.9` (`OHQC-1`), `2^-196.4` (`OHQC-3`), and `2^-257.0` (`OHQC-5`), strict public-key and ciphertext canonicality enforcement, and constant-time implicit rejection.
2. **`Origami-512` & `OrigamiDerive` Dual-Stream Symmetric Layer**: 16-round 512-bit invertible permutation combining single-cycle 2-adic `tstep64(x) = x + ((x * x) | c)` (`c | 5`), 64-bit bit-reversal, involutive `fold1d` and `pair_hyperplane_crease` reflections, and 3-stage 8-lane ARX butterflies, XOR-combined with domain-separated `SHAKE256` (`FIPS 202`).
3. **`Origami-AONT` Wide-Block Pre-Conditioning & Dual Blinded FO Verification**: Keyed Feistel + `fold1d` all-or-nothing bijection over 128-bit (`OHQC-1`), 192-bit (`OHQC-3`), and 256-bit (`OHQC-5`) message payloads, paired with unconditional Fujisaki-Okamoto re-encryption and dual blinded ciphertext accumulators (`Origami-512` + `SHAKE256`) hardened against partial-codeword and side-channel distinguishers.

Companion C + Assembly reference library: **[`everanium/ohqc-c`](https://github.com/everanium/ohqc-c)**.

[![Go Reference](https://pkg.go.dev/badge/github.com/everanium/ohqc.svg)](https://pkg.go.dev/github.com/everanium/ohqc)
[![golangci-lint](https://img.shields.io/badge/golangci--lint-passing-green)](https://golangci-lint.run)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](https://github.com/everanium/ohqc)
[![License: Apache-2.0 / MIT](https://img.shields.io/badge/License-Apache_2.0_OR_MIT-blue.svg)](#license)

---

## Overview

`ohqc` instantiates the Hamming Quasi-Cyclic (HQC) code-based KEM paradigm ([Aguilar Melchor et al., IEEE Trans. Inf. Theory 2018](https://doi.org/10.1109/TIT.2018.2804444)) over primitive prime degrees `n` (`2` primitive modulo `n`, so `X^n - 1 = (X - 1) * Phi_n(X)` over `GF(2)`) with four defense-in-depth structural layers:

- **Overflow-Safe Binary Polynomial Arithmetic in `GF(2)[X]/(X^n - 1)`**: Hierarchical 3-way and 2-way Karatsuba decomposition (`288 = 3 * 3 * 32` words for `OHQC-1`, `576 = 2 * 288` words for `OHQC-3`, `960 = 3 * 320` words for `OHQC-5`) achieves zero intermediate degree growth and zero `(1 + X)` divisions, followed by single-pass cyclic folding modulo `X^n - 1`.
- **Division-Free 192-Bit Constant-Time Fixed-Weight Sampling**: Samples fixed-weight support sets (`omega`, `omega_r`, `omega_e`) via constant-time Robert Floyd sampling driven by 192-bit fixed-point `floor(U_k * bound / 2^192)` (`3` `64x64->128` multiplies, zero hardware `DIV` instructions), fixed-topology Batcher odd-even mergesort sized to `omega`, constant-shift `ctSingleBit64` mask generation, and SIMD / unrolled L1-resident word sweeps.
- **Constant-Time Concatenated `RS + Dup_m-RM(1,7)` Decoding**: Decodes duplicated first-order Reed-Muller blocks via 7-stage 128-point Fast Hadamard Transforms (`FHT-128`) and branchless `FindPeaks`, followed by branchless Berlekamp-Massey key-equation solving, Chien root search, Forney error evaluation, and full syndrome re-verification over `GF(2^8) = GF(2)[z] / (z^8 + z^4 + z^3 + z + 1)` (`0x11B`, primitive element `alpha = 0x03`).
- **`Origami-512` Dual-Stream PRF, `Origami-AONT`, and Blinded FO Equality**: Every symmetric expansion in `OrigamiDerive` XORs an independent `SHAKE256` stream with a 256-bit rate `Origami-512` duplex-counter stream; `OrigamiAONT` couples all `k` message bytes across `PK_digest` and `salt` prior to `RS + RM` encoding; and `Decaps` unconditionally re-encrypts the candidate message and compares `(u, v)` against `(u', v')` through per-decapsulation blinded `Origami-512` and `SHAKE256` accumulators.
- **Zero External Crypto Heap Escapes & Full Register/Stack Hygiene**: Includes an internal zero-allocation value-struct `Keccak-f[1600]` / `SHAKE256` sponge (`go.mod` depends solely on `golang.org/x/sys`), pooled scratch arenas (`0 allocs/op` steady-state across `KeyGenDerand{1,3,5}`, `PublicKey{1,3,5}.EncapsDerand`, `ExpandedSecretKey{1,3,5}.Decaps`, and `DecapsFromSeed{1,3,5}`), concurrency-safe `ExpandedSecretKey.Close()`, and verified stack/register scrubbing across all tiers.

---

## Public API

**See [`API.md`](API.md) for the complete function-by-function specification, exact Go signatures, type definitions, error values, and parameter sizes.**

| Category | Exported Symbols | Key / Seed | Ciphertext / State | Summary |
| :--- | :--- | :---: | :---: | :--- |
| **[Constants & Sizes](API.md#1-types-and-constants)** | `Version{,Major,Minor,Patch}`, `SecretKeySeedSize`, `SharedSecretSize`, `SaltSize`, `OHQC{1,3,5}{PublicKey,Ciphertext,Coins,Message}Size` | 32–7,237 B | 4,433–14,421 B | Semantic version constants and exact byte-length constants for `OHQC-1`, `OHQC-3`, and `OHQC-5` |
| **[Tier Types & Dispatch](API.md#2-runtime-dispatch-self-test-and-memory-zeroization)** | `TierID`, `TierAuto`, `TierPureGo`, `TierPCLMUL`, `TierAVX2`, `TierAVX512`, `TierARM64`, `TierARMCrypto`, `Tier`, `TierCode`, `AvailableTiers`, `SetTier`, `SetTierCode`, `UseHardwareAcceleration`, `SelfTest`, `Zeroize` | — | — | Runtime ISA tier introspection/override (`OHQC_FORCE_TIER` / `OHQC_TIER`), CAST `SelfTest`, and DSE-safe `Zeroize` |
| **[Typed KEM (`OHQC-1/3/5`)](API.md#3-strongly-typed-kem-api-ohqc-1-ohqc-3-ohqc-5)** | `PublicKey{1,3,5}`, `ExpandedSecretKey{1,3,5}`, `KeyGen{1,3,5}`, `KeyGenDerand{1,3,5}`, `ParsePublicKey{1,3,5}`, `ExpandSecretKey{1,3,5}`, `DecapsFromSeed{1,3,5}` | 32–7,237 B | 4,433–14,421 B | Compile-time sized KEM types and zero-allocation `Encaps*` / `Decaps*` methods with `Close()` zeroization |
| **[Polymorphic `ParamSet` API](API.md#4-polymorphic-paramset-kem-api)** | `ParamSet` (`OHQC1`, `OHQC3`, `OHQC5`), `PublicKey`, `ExpandedSecretKey`, `KeyGen`, `KeyGenDerand`, `ParsePublicKey`, `ExpandSecretKey`, `Encaps`, `EncapsDerand`, `DecapsFromSeed` | 32–7,237 B | 4,433–14,421 B | Algorithm-agile KEM interface parameterized by `ParamSet` |
| **[Low-Level Primitives](API.md#5-low-level-cryptographic-primitives)** | `OrigamiPermute512`, `OrigamiPermute512Inv`, `OrigamiDerive`, `OrigamiAONT`, `OrigamiAONTInv`, `GF256Mul`, `GF256Inv` | 1–64 B | 1–64 B | 512-bit `Origami` bijection and inverse, dual-stream KDF/PRG, wide-block AONT bijection, and constant-time `GF(2^8)` arithmetic |

---

## Cryptographic Constructions & Parameters

### 1. Parameter Sets (`OHQC-1`, `OHQC-3`, `OHQC-5`)

Every parameter set uses a prime ring degree `n` for which `2` generates the multiplicative group `(Z/nZ)*` (`ord_n(2) = n - 1`), preventing non-trivial cyclotomic factor splitting of `(X^n - 1) / (X - 1)` over `GF(2)`:

| Parameter | `OHQC-1` (Cat 1) | `OHQC-3` (Cat 3) | `OHQC-5` (Cat 5) |
| :--- | :---: | :---: | :---: |
| Ring degree `n` (`ord_n(2) = n - 1`) | `17,669` | `35,851` | `57,637` |
| 64-bit polynomial words `W` (`topBits` / `topMask`) | `277` (`5` / `0x1F`) | `561` (`11` / `0x7FF`) | `901` (`37` / `0x1FFFFFFFFF`) |
| Packed polynomial bytes `UBytes` (`unusedMask`) | `2,209` (`0xE0`) | `4,482` (`0xF8`) | `7,205` (`0xE0`) |
| Secret key support weight `omega` (`x`, `y`) | `67` | `101` | `132` |
| Encryption weights `omega_r` (`r1`, `r2`) / `omega_e` (`e`) | `76 / 76` | `114 / 114` | `150 / 150` |
| Outer Reed-Solomon `[n1, k, 2*delta + 1]` over `GF(2^8)` | `[46, 16, 31]` (`delta = 15`) | `[56, 24, 33]` (`delta = 16`) | `[90, 32, 59]` (`delta = 29`) |
| Inner `Dup_m-RM(1,7)` multiplicity `m_dup` (`n2` bits) | `3` (`384` b) | `5` (`640` b) | `5` (`640` b) |
| Truncated `v` words `vWords = W - 1` (`vBytes`) | `276` (`2,208` B) | `560` (`4,480` B) | `900` (`7,200` B) |
| **Public Key Size** (`seed_pk [32] \|\| s [UBytes]`) | **`2,241` B** | **`4,514` B** | **`7,237` B** |
| **Ciphertext Size** (`u [UBytes] \|\| v [vBytes] \|\| salt [16]`) | **`4,433` B** | **`8,978` B** | **`14,421` B** |
| **Secret Key Seed / Shared Secret / Coins** | `32` B / `32` B / `32` B | `32` B / `32` B / `40` B | `32` B / `32` B / `48` B |
| Model 2 Decryption Failure Rate `log2(DFR)` | **`-127.9`** (`< 2^-127`) | **`-196.4`** (`< 2^-192`) | **`-257.0`** (`< 2^-256`) |

---

### 2. `Origami-512` Permutation, `OrigamiDerive`, and `Origami-AONT`

1. **`OrigamiPermute512` & `OrigamiPermute512Inv` (16 Rounds, 512-Bit State `st[0..7]`)**:
   Each round `r` (`0 <= r < 16`) applies four invertible layers across the eight 64-bit lanes:
   - **2-Adic Single-Cycle T-Function & Bit-Reversal**: XORs `roundConst[8*r + i]`, applies the Klimov-Shamir single-cycle 2-adic map `tstep64(x, c) = (x + ((x * x) | c)) mod 2^64` where `(c & 5) == 5` (inverted in `OrigamiPermute512Inv` via 64-step 2-adic Hensel lifting), reverses all 64 bits (`bits.Reverse64` breaking 2-adic valuation monotonicity between high and low bit positions), rotates left by `laneRot[i]`, and applies the involutive threshold reflection `fold1d(x, tau1D[8*r + i])`.
   - **Pairwise Hyperplane Crease**: Applies the involutive conditional swap `(a, b) -> (b, a)` iff `(a + b) mod 2^64 < tauPair[r]` across adjacent lane pairs `(0,1), (2,3), (4,5), (6,7)`.
   - **3-Stage 8-Lane ARX Butterfly**: Mixes stride-1, stride-2, and stride-4 lane pairs via modular addition and XOR-rotations (`{13, 29, 41, 53}`, `{17, 31, 47, 59}`, `{19, 37, 43, 61}`).
2. **`OrigamiDerive` Dual-Stream Hybrid PRG**:
   Encodes `(domainTag, seed, ctx)` into a canonical length-prefixed transcript and XORs `SHAKE256("OHQC-v1-SHAKE" || transcript)` with a 256-bit rate `Origami-512` duplex-sponge + bit-reversed counter stream (`blk[4] ^= ctr`, `blk[5] ^= bitrev64(ctr)`), ensuring pseudorandom security holds whenever either `Keccak-f[1600]` or `Origami-512` behaves as an ideal permutation.
3. **`Origami-AONT` Wide-Block Bijection**:
   Derives `(K[0..3], M[0..3])` from `SHAKE256("OHQC-v1-AONT" || paramTag || pkDigest || salt)` and transforms the `k`-byte message (`2`, `3`, or `4` 64-bit words) through an 8-round (`16 B` / `32 B`) or 12-round (`24 B`) balanced/type-1 Feistel network keyed by `OrigamiPermute512` with alternating modular addition and XOR round couplings, terminated by masked `fold1d` reflections. Flipping any bit of the decoded `RS` payload diffuses across all `k` message bytes prior to `G(m, pkDigest, salt)` derivation.
4. **Strict Canonicality & Dual Blinded FO Verification**:
   - `ParsePublicKey*` rejects any public key whose trailing byte has non-zero bits in `unusedMask` (`0xFF << (n & 7)`).
   - `Decaps*` checks `canonOk` on `uRaw`, decodes `w = v ⊕ (y * u mod (X^n - 1))` in constant time, unconditionally re-encrypts `(u', v')`, derives per-ciphertext blinding keys `(rho_orig, rho_keccak)` from `(blind_seed, H(ct))`, compares `OrigamiAcc(u, v) == OrigamiAcc(u', v')` and `KeyedSHAKE256Acc(u, v) == KeyedSHAKE256Acc(u', v')` in constant time, and blends `k_real` vs `k_rej` via branchless bitmasks.

---

## Hardware Acceleration

At package initialization, `ohqc` probes CPU capabilities (`cpu_amd64.go`, `cpu_arm64.go`) and selects the highest supported tier:

| Tier | Architectures | Required ISA Extensions | Accelerated Hot Paths |
| :--- | :--- | :--- | :--- |
| **`avx512`** | Intel Ice Lake+, AMD Zen 4+ | `AVX-512F/BW/DQ/VL + VPCLMULQDQ + GFNI` | 8-way transposed ZMM `OrigamiDerive` counter squeeze + batched absorb + immediate-shuffle ZMM `Origami-512`, 512-bit ZMM `VPCLMULQDQ` batched 8x8 polynomial leaves, `GFNI` (`VGF2P8MULB` / `VGF2P8AFFINEINVQB`) RS codecs, ZMM support scatter, `FHT-128`, and `VPTERNLOGQ` `Keccak-f[1600]` |
| **`avx2`** | Intel Haswell+, AMD Zen 1+ | `AVX + AVX2 + BMI1 + SSE4.1 + PCLMULQDQ` | 4-way transposed YMM `OrigamiDerive` counter squeeze + batched absorb + YMM `Origami-512`, pure-YMM `VPCLMULQDQ` / `PCLMULQDQ` batched 4x4 polynomial leaves, vectorized `GFNI` / `VPSHUFB` `GF(2^8)` RS codecs, YMM support scatter, `FHT-128`, and 64-bit `BMI1` `ANDNQ` `Keccak-f[1600]` |
| **`pclmul`** | Intel Westmere+, AMD Bulldozer+ | `SSE4.1 + PCLMULQDQ` | 128-bit XMM `PCLMULQDQ` batched 2x2 polynomial leaves, vectorized `PSHUFB` `GF(2^8)` RS codecs, `SSE4.1` `FHT-128` and support scatter, batched 64-bit GPR `Origami-512`, and 64-bit GPR `Keccak-f[1600]` |
| **`arm64`** | Apple Silicon, AWS Graviton, ARMv8-A+ | `NEON (ASIMD) + PMULL (FEAT_PMULL)` | 128-bit NEON `PMULL` / `PMULL2` batched 2x2 polynomial leaves, 64-bit GPR `RBIT` `Origami-512` (batched absorb & counter squeeze), 64-bit GPR `Keccak-f[1600]`, and NEON `VTBL` `GF(2^8)` RS codecs, `FHT-128`, and support scatter |
| **`purego`** | All architectures (`386`, `s390x`, `riscv64`, `wasm`, ...) | Portable 64-bit Go | Constant-time stride-5 non-carrying `clmul64CT` + hierarchical Karatsuba, division-free 192-bit Floyd sampler with `omega`-sized Batcher sort and 4-way unrolled support scatter, branchless `FHT-128` & BM/Chien-Forney RS decoder |

> **Register and stack zeroization:** Hardware assembly routines run with 0-byte stack frames (`NOSPLIT`) and scrub all touched SIMD vector registers (`PXOR` / `VPXOR` / `VPXORD`, executing `VZEROUPPER` strictly after vector register zeroing on `x86-64`; `VEOR` on `V0..V31` on `arm64`) and scratch general-purpose registers before `RET`. Portable Go kernels execute inside `//go:noinline` body functions followed by sibling stack-frame and GPR scrubbers (`wipeKernelStack`, `wipeSoftwareStack`), while pooled scratch arenas (`kemScratch`, `polyMulScratch`, `amd64PolyArena`, `arm64PolyArena`) scrub active ranges before returning to `sync.Pool`. Verified by `TestFusedKernelsLeaveNoSecretInFrame` (`ohqc_zeroize*_test.go`).

---

## Benchmarks

### 1. Intel Core i7-11700K (`3.60 GHz`, `linux/amd64`)

Single-goroutine latency in microseconds (`µs/op`, `0 allocs/op` across `KeyGenDerand*`, `PublicKey*.EncapsDerand`, `ExpandedSecretKey*.Decaps`, and `DecapsFromSeed*`):

| Operation | `purego` (µs) | `pclmul` (µs) | `avx2` (µs) | `avx512` (µs) | Speedup (`avx512` vs `purego`) |
| :--- | ---: | ---: | ---: | ---: | :---: |
| **`OHQC-1` KeyGen** | 460.5 | 126.3 | 72.8 | **50.2** | 9.2x |
| **`OHQC-1` Encaps (`PublicKey1`)** | 913.5 | 248.7 | 165.8 | **127.9** | 7.1x |
| **`OHQC-1` Encaps (raw `pk` bytes)** | 969.8 | 298.0 | 190.6 | **145.8** | 6.7x |
| **`OHQC-1` Decaps (`ExpandedSecretKey1`)** | 1,557.3 | 461.9 | 320.6 | **247.1** | 6.3x |
| **`OHQC-1` DecapsFromSeed** | 2,024.6 | 593.5 | 391.5 | **316.1** | 6.4x |
| **`OHQC-3` KeyGen** | 1,224.2 | 250.4 | 145.6 | **96.9** | 12.6x |
| **`OHQC-3` Encaps (`PublicKey3`)** | 2,447.6 | 490.6 | 344.1 | **257.3** | 9.5x |
| **`OHQC-3` Encaps (raw `pk` bytes)** | 2,582.0 | 585.2 | 382.1 | **287.6** | 9.0x |
| **`OHQC-3` Decaps (`ExpandedSecretKey3`)** | 3,948.3 | 955.2 | 640.3 | **506.6** | 7.8x |
| **`OHQC-3` DecapsFromSeed** | 5,163.6 | 1,159.9 | 795.4 | **606.6** | 8.5x |
| **`OHQC-5` KeyGen** | 2,599.2 | 431.5 | 262.0 | **173.7** | 15.0x |
| **`OHQC-5` Encaps (`PublicKey5`)** | 5,187.6 | 860.2 | 617.0 | **452.2** | 11.5x |
| **`OHQC-5` Encaps (raw `pk` bytes)** | 5,490.0 | 1,002.3 | 674.3 | **496.8** | 11.0x |
| **`OHQC-5` Decaps (`ExpandedSecretKey5`)** | 8,857.1 | 1,555.0 | 1,121.2 | **857.5** | 10.3x |
| **`OHQC-5` DecapsFromSeed** | 10,906.3 | 2,010.1 | 1,381.4 | **1,036.1** | 10.5x |
| `PolyMulMod` (`OHQC-1 / 3 / 5`) | 311.4 / 930.9 / 2,177.5 | 17.7 / 52.8 / 130.6 | 13.6 / 40.4 / 101.0 | **9.8 / 28.3 / 71.0** | 30.7x–32.9x |
| `FHT128Decode` (`OHQC-1 / 3 / 5`) | 39.4 / 55.9 / 89.6 | 5.4 / 7.6 / 12.3 | 1.8 / 2.6 / 4.2 | **1.6 / 2.3 / 3.6** | 24.6x–25.1x |
| `RSDecodeCT` (`OHQC-1 / 3 / 5`) | 76.7 / 95.8 / 274.1 | 15.0 / 18.0 / 41.0 | 0.67 / 0.72 / 1.21 | **0.76 / 0.79 / 1.32** | 101.2x–208.1x |
| `OrigamiPermute512` (ns/op) | 541.2 ns | 365.5 ns | 251.9 ns | **227.8 ns** | 2.4x |

### 2. AWS Graviton4 Neoverse-V2 (`c8g.4xlarge`, `linux/arm64`)

Single-goroutine latency in microseconds (`µs/op`, `0 allocs/op` on pre-parsed and seed-based fixed-array paths):

| Operation | `purego` (µs) | `arm64` NEON + PMULL (µs) | Speedup (`arm64` vs `purego`) |
| :--- | ---: | ---: | :---: |
| **`OHQC-1` KeyGen** | 469.9 | **115.5** | 4.1x |
| **`OHQC-1` Encaps (`PublicKey1`)** | 934.3 | **231.8** | 4.0x |
| **`OHQC-1` Encaps (raw `pk` bytes)** | 975.3 | **271.8** | 3.6x |
| **`OHQC-1` Decaps (`ExpandedSecretKey1`)** | 1,574.9 | **460.2** | 3.4x |
| **`OHQC-1` DecapsFromSeed** | 2,053.4 | **587.7** | 3.5x |
| **`OHQC-3` KeyGen** | 1,284.3 | **227.2** | 5.7x |
| **`OHQC-3` Encaps (`PublicKey3`)** | 2,560.1 | **468.7** | 5.5x |
| **`OHQC-3` Encaps (raw `pk` bytes)** | 2,639.6 | **575.2** | 4.6x |
| **`OHQC-3` Decaps (`ExpandedSecretKey3`)** | 4,092.1 | **913.4** | 4.5x |
| **`OHQC-3` DecapsFromSeed** | 5,391.1 | **1,117.0** | 4.8x |
| **`OHQC-5` KeyGen** | 2,809.8 | **407.2** | 6.9x |
| **`OHQC-5` Encaps (`PublicKey5`)** | 5,613.6 | **865.1** | 6.5x |
| **`OHQC-5` Encaps (raw `pk` bytes)** | 5,734.4 | **959.8** | 6.0x |
| **`OHQC-5` Decaps (`ExpandedSecretKey5`)** | 8,938.3 | **1,525.6** | 5.9x |
| **`OHQC-5` DecapsFromSeed** | 11,776.0 | **2,039.2** | 5.8x |
| `PolyMulMod` (`OHQC-1 / 3 / 5`) | 351.3 / 1,054.8 / 2,430.9 | **20.0 / 58.1 / 142.8** | 17.0x–18.1x |
| `FHT128Decode` (`OHQC-1 / 3 / 5`) | 39.8 / 56.0 / 90.0 | **4.4 / 6.4 / 10.3** | 8.8x–9.1x |
| `RSDecodeCT` (`OHQC-1 / 3 / 5`) | 92.4 / 115.4 / 326.9 | **19.6 / 22.6 / 48.2** | 4.7x–6.8x |
| `OrigamiPermute512` (ns/op) | 434.0 ns | **236.1 ns** | 1.8x |

### 3. Comparison with Upstream NIST HQC Implementations

Head-to-head latency (`KeyGen` / `Encaps` / `DecapsFromSeed`, in `µs/op`) measured on the same `i7-11700K` and `Graviton4` hosts against the upstream HQC reference (`ref`) and `x86_64/avx256` C implementations:

| Platform / Implementation | Cat 1 (`KeyGen` / `Encaps` / `DecapsSeed`) | Cat 3 (`KeyGen` / `Encaps` / `DecapsSeed`) | Cat 5 (`KeyGen` / `Encaps` / `DecapsSeed`) |
| :--- | :---: | :---: | :---: |
| **`i7-11700K` — Upstream HQC (`ref` C)** | 1,173.8 / 2,296.4 / 4,641.7 | 3,501.1 / 7,047.9 / 14,074.8 | 8,468.7 / 16,907.2 / 33,990.1 |
| **`i7-11700K` — `OHQC` Go (`purego`)** | 460.5 / 969.8 / 2,024.6 | 1,224.2 / 2,582.0 / 5,163.6 | 2,599.2 / 5,490.0 / 10,906.3 |
| **`i7-11700K` — `OHQC` Go (`avx2` / `avx512`)** | 72.8 / 190.6 / 391.5 (`avx2`)<br/>**50.2 / 145.8 / 316.1 (`avx512`)** | 145.6 / 382.1 / 795.4 (`avx2`)<br/>**96.9 / 287.6 / 606.6 (`avx512`)** | 262.0 / 674.3 / 1,381.4 (`avx2`)<br/>**173.7 / 496.8 / 1,036.1 (`avx512`)** |
| **`i7-11700K` — Upstream HQC (`x86_64/avx256`)** | 17.1 / 34.9 / 85.8 | 41.4 / 81.5 / 190.8 | 83.9 / 168.0 / 381.0 |
| **`Graviton4` — Upstream HQC (`ref` C)** | 1,088.2 / 2,168.9 / 4,375.4 | 3,296.4 / 6,562.9 / 13,162.4 | 8,360.2 / 16,666.6 / 33,423.6 |
| **`Graviton4` — `OHQC` Go (`arm64` NEON + PMULL)** | **115.5 / 271.8 / 587.7** | **227.2 / 575.2 / 1,117.0** | **407.2 / 959.8 / 2,039.2** |

- **ARM64 & Portable Speedup**: Upstream HQC ships no `ARM64` (`NEON` / `PMULL`) backend (its `src/ref` headers also include x86-specific `<immintrin.h>` unconditionally); on AWS Graviton4, `OHQC` (`arm64`) runs **7.4x–20.5x faster** than upstream HQC (`ref`), while portable `purego` runs **2.2x–3.3x faster** than upstream `ref` on both architectures.
- **Architectural & Hardening Scope on `x86-64`**: Upstream HQC (`x86_64/avx256`) uses single-stream `SHAKE256`, rejection-loop fixed-weight sampling in key generation, unzeroized mutable `.bss` global polynomial buffers (`gf2x.c`, non-reentrant across threads), and implementation-specific KATs that differ between `ref` and `x86_64`. `OHQC` additionally computes dual `SHAKE256 + Origami-512` streams across every seed and vector derivation, `OrigamiAONT` wide-block pre-conditioning, dual blinded FO ciphertext accumulators, division-free constant-time 192-bit sampling with zero rejection loops, goroutine-safe pooled workspaces with full stack and register scrubbing on every call, and bit-identical KATs across all five tiers and endiannesses.

---

## Security Scope & Physical Side-Channel Note

- **QCSD Bit-Security vs. Symmetric Hardening**: `Origami-512`, `OrigamiDerive`, `OrigamiAONT`, and the dual blinded ciphertext accumulators provide symmetric defense-in-depth, coupled XOF stream diversity, all-or-nothing pre-encoding diffusion, and constant-time software hardening inside the Fujisaki-Okamoto transform without increasing quasi-cyclic syndrome-decoding (`QCSD`) bit-security (`pk -> sk`), which is governed strictly by `(n, omega, omega_r, omega_e)`.
- **Physical Power / EM Side Channels**: Constant-time software execution, unmasked `OrigamiAONT`, and deterministic Fujisaki-Okamoto re-encryption (`EncryptFromSeed` and Reed-Solomon parity generation) defend against remote and co-resident software timing/cache observers, but do not by themselves defeat physical single-trace or multi-trace differential power/electromagnetic (`DPA`/`EMA`) attacks on HQC-family decoders and re-encryption pipelines (Ueno et al., TCHES 2022; Goy et al., TCHES 2024), which require hardware countermeasures or higher-order boolean masking.

---

## Cryptanalytic & Algebraic Verification Suite (`analysis/`)

[`analysis/README.md`](analysis/README.md) provides reproducible Python, Go, and C verification tools validating the security and algebraic claims of OHQC:
- **Model 2 Decryption Failure Rate (DFR)**: Convolves exact binomial/hypergeometric error weights through duplicated `RM(1,7)` and outer `[n1, k, 2*delta + 1]` Reed-Solomon decoding (`2^-127.9` for `OHQC-1`, `2^-196.4` for `OHQC-3`, `2^-257.0` for `OHQC-5`).
- **Information-Set Decoding (ISD) Work Factors**: Evaluates Prange, Stern/Dumer, BJMM, May-Ozerov, `MAGE-Stern`, `KT17` quantum walks, and Canto-Torres/Sendrier quasi-cyclic DOOM bounds on balanced `(x, y)` (distinguishing proven `sqrt(n)` `ExD` syndrome-shift speedup — `141.3 / 208.9 / 270.6` bits `BJMM-ExD`, `136.3 / 203.3 / 264.8` bits `BJMM-Asym ExD`, `135.0 / 202.3 / 263.9` bits `MAGE-Stern ExD` — and conservative `-log2(n)` `CnD` bounds at `128.6 / 194.9 / 255.9` bits, vs full-cost joint ciphertext `(r1, r2, e)` at `M = 1`).
- **Klimov-Shamir Single-Cycle & 2-Adic Valuation Mixing**: Verifies maximal single-cycle period `2^k` of `x + ((x^2) | c)` when `(c & 5) == 5` and empirical `bitrev64` + `fold1d` 2-adic valuation dispersion (`Delta v_2`).
- **Polynomial Multiplication Overflow Audit**: Confirms zero degree-overflow across full-degree dense polynomials in `GF(2)[X]/(X^n - 1)` across `OHQC-1`, `OHQC-3`, and `OHQC-5`.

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
