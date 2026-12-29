## Public API Reference (`github.com/everanium/ohqc`)

Complete reference for all exported constants, types, errors, methods, and functions in package `ohqc` ([`constants.go`](constants.go), [`cpu.go`](cpu.go), [`ohqc.go`](ohqc.go)).
For architectural details, cryptographic design, algebraic verification, and benchmarks, see [`README.md`](README.md) and [`analysis/README.md`](analysis/README.md).
Companion C99 + Assembly + PQClean + SUPERCOP reference library: **[everanium/ohqc-c](https://github.com/everanium/ohqc-c)**.

---

## Table of Contents

1. [Types and Constants](#1-types-and-constants)
2. [Runtime Dispatch, Self-Test, and Memory Zeroization](#2-runtime-dispatch-self-test-and-memory-zeroization)
3. [Strongly-Typed KEM API (OHQC-1, OHQC-3, OHQC-5)](#3-strongly-typed-kem-api-ohqc-1-ohqc-3-ohqc-5)
4. [Polymorphic `ParamSet` KEM API](#4-polymorphic-paramset-kem-api)
5. [Low-Level Cryptographic Primitives](#5-low-level-cryptographic-primitives)
6. [Errors](#6-errors)
7. [Zeroization & Stack Hygiene Guarantees](#7-zeroization--stack-hygiene-guarantees)
8. [Usage Examples](#8-usage-examples)

---

### 1. Types and Constants

#### 1.1 Execution Tier Type and Constants (`cpu.go`)

`type TierID int` identifies a hardware or software execution tier returned by `TierCode()` and accepted by `SetTierCode(id TierID)`.

| Constant | Type | Value | Tier Name (`Tier()`) | Accepted Aliases (`SetTier`) | Required ISA Extensions |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `TierAuto` | `TierID` | 0 | (auto-select) | `"auto"` | Selects the highest supported hardware tier at initialization |
| `TierPureGo` | `TierID` | 1 | `"purego"` | `"purego"`, `"purec"`, `"scalar"`, `"gpr"` | Portable constant-time 64-bit software implementation (all architectures) |
| `TierPCLMUL` | `TierID` | 2 | `"pclmul"` | `"pclmul"`, `"sse41"` | x86-64 SSE4.1 + PCLMULQDQ (128-bit XMM) |
| `TierAVX2` | `TierID` | 3 | `"avx2"` | `"avx2"`, `"vex"`, `"vpclmulavx2"` | x86-64 AVX + AVX2 + BMI1 + SSE4.1 + PCLMULQDQ (+ optional VEX VPCLMULQDQ / VEX GFNI) + OS XSAVE YMM |
| `TierAVX512` | `TierID` | 4 | `"avx512"` | `"avx512"` | x86-64 AVX-512F + AVX-512BW + AVX-512DQ + AVX-512VL + VPCLMULQDQ + GFNI + OS XSAVE ZMM |
| `TierARM64` | `TierID` | 5 | `"arm64"` | `"arm64"`, `"neon"`, `"pmull"`, `"sve"`, `"sve2"` | ARM64 NEON (ASIMD) + PMULL (FEAT_PMULL) |
| `TierARMCrypto` | `TierID` | 5 | `"arm64"` | — | Alias for `TierARM64` |

#### 1.2 Version, KEM Byte-Size, and Hamming Weight Constants (`constants.go`)

| Constant | Value | Description |
| :--- | :---: | :--- |
| `Version` | `"0.2.1"` | Semantic version string of `ohqc` |
| `VersionMajor` | `0` | Major version number |
| `VersionMinor` | `2` | Minor version number |
| `VersionPatch` | `1` | Patch version number |
| `SecretKeySeedSize` | 32 | 256-bit secret key seed size (`dkSeed`) in bytes across all parameter sets |
| `SharedSecretSize` | 32 | 256-bit KEM shared secret size (`ss`) in bytes across all parameter sets |
| `SaltSize` | 16 | 128-bit per-ciphertext salt size in bytes across all parameter sets |
| `OHQC1PublicKeySize` | 2,241 | Serialized public key size for OHQC-1 (seed_pk [32] \|\| s [2,209]) |
| `OHQC1CiphertextSize` | 4,433 | Serialized ciphertext size for OHQC-1 (u [2,209] \|\| v [2,208] \|\| salt [16]) |
| `OHQC1CoinsSize` | 32 | Derandomized encapsulation coins length for OHQC-1 (m [16] \|\| salt [16]) |
| `OHQC1MessageSize` | 16 | Internal message payload size k in bytes for OHQC-1 |
| `OHQC1Omega` | 73 | Secret key polynomial Hamming weight omega (x, y) for OHQC-1 |
| `OHQC1OmegaR` | 76 | Ephemeral randomizer polynomial Hamming weight omega_r (r1, r2) for OHQC-1 |
| `OHQC1OmegaE` | 76 | Ephemeral error polynomial Hamming weight omega_e (e) for OHQC-1 |
| `OHQC3PublicKeySize` | 4,514 | Serialized public key size for OHQC-3 (seed_pk [32] \|\| s [4,482]) |
| `OHQC3CiphertextSize` | 8,978 | Serialized ciphertext size for OHQC-3 (u [4,482] \|\| v [4,480] \|\| salt [16]) |
| `OHQC3CoinsSize` | 40 | Derandomized encapsulation coins length for OHQC-3 (m [24] \|\| salt [16]) |
| `OHQC3MessageSize` | 24 | Internal message payload size k in bytes for OHQC-3 |
| `OHQC3Omega` | 109 | Secret key polynomial Hamming weight omega (x, y) for OHQC-3 |
| `OHQC3OmegaR` | 116 | Ephemeral randomizer polynomial Hamming weight omega_r (r1, r2) for OHQC-3 |
| `OHQC3OmegaE` | 116 | Ephemeral error polynomial Hamming weight omega_e (e) for OHQC-3 |
| `OHQC5PublicKeySize` | 7,237 | Serialized public key size for OHQC-5 (seed_pk [32] \|\| s [7,205]) |
| `OHQC5CiphertextSize` | 14,421 | Serialized ciphertext size for OHQC-5 (u [7,205] \|\| v [7,200] \|\| salt [16]) |
| `OHQC5CoinsSize` | 48 | Derandomized encapsulation coins length for OHQC-5 (m [32] \|\| salt [16]) |
| `OHQC5MessageSize` | 32 | Internal message payload size k in bytes for OHQC-5 |
| `OHQC5Omega` | 141 | Secret key polynomial Hamming weight omega (x, y) for OHQC-5 |
| `OHQC5OmegaR` | 152 | Ephemeral randomizer polynomial Hamming weight omega_r (r1, r2) for OHQC-5 |
| `OHQC5OmegaE` | 152 | Ephemeral error polynomial Hamming weight omega_e (e) for OHQC-5 |

#### 1.3 Parameter Set Identifier (`ohqc.go`)

`type ParamSet uint8` enumerates the three OHQC security categories:
- `OHQC1 ParamSet = 1` (`"OHQC-1"`, NIST Category 1)
- `OHQC3 ParamSet = 3` (`"OHQC-3"`, NIST Category 3)
- `OHQC5 ParamSet = 5` (`"OHQC-5"`, NIST Category 5)

Methods on `ParamSet`:
- `(ps ParamSet) Valid() bool`
- `(ps ParamSet) String() string`
- `(ps ParamSet) PublicKeySize() int`
- `(ps ParamSet) CiphertextSize() int`
- `(ps ParamSet) CoinsSize() int`
- `(ps ParamSet) MessageSize() int`
- `(ps ParamSet) SecretKeySeedSize() int`
- `(ps ParamSet) SharedSecretSize() int`

---

### 2. Runtime Dispatch, Self-Test, and Memory Zeroization

Runtime CPU tier introspection/override, Known-Answer Self-Test (CAST), and DSE-resistant buffer scrubbing ([`cpu.go`](cpu.go), [`ohqc.go`](ohqc.go)).

| Function Signature | Return Type | Description |
| :--- | :---: | :--- |
| `Tier() string` | `string` | Active dispatch tier name: `"avx512"`, `"avx2"`, `"pclmul"`, `"arm64"`, or `"purego"` |
| `TierCode() TierID` | `TierID` | Active dispatch tier identifier (`TierPureGo`..`TierARM64`) |
| `AvailableTiers() []string` | `[]string` | Ordered slice of execution tier names supported on the current CPU (always begins with `"purego"`) |
| `SetTier(name string) error` | `error` | Overrides the active tier by canonical name or alias; also configurable at startup via `OHQC_FORCE_TIER` or `OHQC_TIER` |
| `SetTierCode(id TierID) error` | `error` | Overrides the active tier by `TierID` (`TierAuto`..`TierARM64`) |
| `UseHardwareAcceleration() bool` | `bool` | Reports whether hardware SIMD / carry-less multiplication acceleration is available and currently active |
| `SelfTest() error` | `error` | Executes a deterministic Known-Answer Self-Test across `OrigamiPermute512` / `OrigamiPermute512Inv`, GF(2^8) inversion, and an OHQC-1 KEM roundtrip with Soft-Margin GMD-RS decoding and implicit-rejection verification |
| `Zeroize(b []byte)` | — | Overwrites slice parameter `b` with zeros and prevents dead-store elimination via `clear(b); runtime.KeepAlive(b)` |

---

### 3. Strongly-Typed KEM API (OHQC-1, OHQC-3, OHQC-5)

Compile-time sized types and functions for high-throughput, goroutine-safe key generation, encapsulation, and decapsulation ([`ohqc.go`](ohqc.go)). `PublicKey1`, `PublicKey3`, and `PublicKey5` cache the expanded public polynomial h and public-key digest, while `ExpandedSecretKey1`, `ExpandedSecretKey3`, and `ExpandedSecretKey5` cache (h, s, x, y, pkDigest, z, blindSeed) protected by a `sync.RWMutex` for concurrent `Decaps` and race-free `Close()`.

#### 3.1 OHQC-1 Functions and Methods

| Signature | Description |
| :--- | :--- |
| `KeyGen1() (pk [2241]byte, dkSeed [32]byte, err error)` | Generates a fresh OHQC-1 keypair from `crypto/rand` |
| `KeyGenDerand1(seed *[32]byte) (pk [2241]byte, dkSeed [32]byte)` | Deterministically generates an OHQC-1 keypair from `seed` (0 allocs/op) |
| `ParsePublicKey1(pkBytes []byte) (*PublicKey1, error)` | Parses `pkBytes`, rejecting invalid lengths or non-zero bits in `pkBytes[2240] & 0xE0` |
| `(*PublicKey1) Bytes() []byte` | Returns a copy of the serialized 2,241-byte public key |
| `(*PublicKey1) Encaps() (ct [4433]byte, ss [32]byte, err error)` | Samples fresh coins from `crypto/rand` and encapsulates a 32-byte shared secret |
| `(*PublicKey1) EncapsDerand(coins *[32]byte) (ct [4433]byte, ss [32]byte)` | Deterministically encapsulates under `coins` (0 allocs/op) |
| `(*PublicKey1) EncapsDerandInto(ctOut *[4433]byte, ssOut *[32]byte, coins *[32]byte)` | Zero-return-copy deterministic encapsulation directly into caller pointers |
| `ExpandSecretKey1(dkSeed *[32]byte) *ExpandedSecretKey1` | Expands a 32-byte `dkSeed` into an in-memory `ExpandedSecretKey1` |
| `(*ExpandedSecretKey1) PublicKey() *PublicKey1` | Returns a copy of the associated `PublicKey1` |
| `(*ExpandedSecretKey1) PublicKeyBytes() []byte` | Returns a copy of the serialized 2,241-byte public key |
| `(*ExpandedSecretKey1) Decaps(ct []byte) (ss [32]byte, err error)` | Constant-time CCA2 decapsulation via Soft-Margin GMD-RS and dual blinded FO verification with implicit rejection (0 allocs/op) |
| `(*ExpandedSecretKey1) DecapsInto(ssOut *[32]byte, ct []byte) error` | Zero-return-copy constant-time decapsulation directly into `ssOut` |
| `(*ExpandedSecretKey1) Close()` | Scrubs all secret polynomial and seed fields in place; subsequent `Decaps` return `ErrClosed` |
| `DecapsFromSeed1(dkSeed *[32]byte, ct []byte) (ss [32]byte, err error)` | One-shot seed expansion, decapsulation, and immediate `Close()` (0 allocs/op) |

#### 3.2 OHQC-3 and OHQC-5 Functions and Methods

OHQC-3 and OHQC-5 provide symmetric types and functions with their respective compile-time array sizes:
- **OHQC-3** (`pk [4514]byte`, `ct [8978]byte`, `coins [40]byte`):
  `PublicKey3`, `ExpandedSecretKey3`, `KeyGen3`, `KeyGenDerand3`, `ParsePublicKey3`, `ExpandSecretKey3`, `DecapsFromSeed3`, plus identical `.Bytes()`, `.Encaps()`, `.EncapsDerand()`, `.EncapsDerandInto()`, `.PublicKey()`, `.PublicKeyBytes()`, `.Decaps()`, `.DecapsInto()`, and `.Close()` methods.
- **OHQC-5** (`pk [7237]byte`, `ct [14421]byte`, `coins [48]byte`):
  `PublicKey5`, `ExpandedSecretKey5`, `KeyGen5`, `KeyGenDerand5`, `ParsePublicKey5`, `ExpandSecretKey5`, `DecapsFromSeed5`, plus identical `.Bytes()`, `.Encaps()`, `.EncapsDerand()`, `.EncapsDerandInto()`, `.PublicKey()`, `.PublicKeyBytes()`, `.Decaps()`, `.DecapsInto()`, and `.Close()` methods.

---

### 4. Polymorphic `ParamSet` KEM API

Slice-oriented wrappers dispatching across `OHQC1`, `OHQC3`, and `OHQC5`:

| Signature | Description |
| :--- | :--- |
| `KeyGen(ps ParamSet) (pk, dkSeed []byte, err error)` | Generates a fresh keypair for `ps` |
| `KeyGenDerand(ps ParamSet, seed []byte) (pk, dkSeed []byte, err error)` | Deterministic key generation from a 32-byte `seed` |
| `ParsePublicKey(ps ParamSet, pkBytes []byte) (*PublicKey, error)` | Parses and canonicality-validates `pkBytes` (`0xE0` / `0xF8` / `0xE0` unused high-bit check) |
| `(*PublicKey) ParamSet() ParamSet` | Returns `OHQC1`, `OHQC3`, or `OHQC5` |
| `(*PublicKey) Bytes() []byte` | Returns a copy of the serialized public key |
| `(*PublicKey) Encaps() (ct, ss []byte, err error)` | Randomized encapsulation on a parsed `*PublicKey` |
| `(*PublicKey) EncapsDerand(coins []byte) (ct, ss []byte, err error)` | Deterministic encapsulation on a parsed `*PublicKey` |
| `ExpandSecretKey(ps ParamSet, dkSeed []byte) (*ExpandedSecretKey, error)` | Expands a 32-byte `dkSeed` for `ps` |
| `(*ExpandedSecretKey) ParamSet() ParamSet` | Returns `OHQC1`, `OHQC3`, or `OHQC5` |
| `(*ExpandedSecretKey) PublicKey() *PublicKey` | Returns the associated `*PublicKey` |
| `(*ExpandedSecretKey) Decaps(ct []byte) (ss []byte, err error)` | Constant-time CCA2 decapsulation via Soft-Margin GMD-RS with implicit rejection |
| `(*ExpandedSecretKey) Close()` | Scrubs all secret key material in place |
| `Encaps(ps ParamSet, pk []byte) (ct, ss []byte, err error)` | One-shot public-key parse + randomized encapsulation |
| `EncapsDerand(ps ParamSet, pk, coins []byte) (ct, ss []byte, err error)` | One-shot public-key parse + deterministic encapsulation |
| `DecapsFromSeed(ps ParamSet, dkSeed, ct []byte) (ss []byte, err error)` | One-shot secret-seed expansion, decapsulation, and zeroization |

---

### 5. Low-Level Cryptographic Primitives

Exported building blocks for cross-implementation Known-Answer Testing and algebraic analysis ([`ohqc.go`](ohqc.go)):

| Function Signature | Domain / Width | Description |
| :--- | :---: | :--- |
| `OrigamiPermute512(state *[8]uint64)` | 512 b (`[8]uint64`) | In-place 16-round forward Origami-512 permutation |
| `OrigamiPermute512Inv(state *[8]uint64)` | 512 b (`[8]uint64`) | In-place 16-round exact inverse Origami-512 permutation (64-step 2-adic Hensel lifting) |
| `OrigamiDerive(dst []byte, domainTag string, seed, ctx []byte)` | arbitrary -> `len(dst)` | Dual-stream SHAKE256 XOR Origami-512 extendable pseudorandom derivation (`len(domainTag) <= 255`) |
| `OrigamiAONT(dst, m []byte, paramTag string, pkDigest *[32]byte, salt *[16]byte) error` | 16, 24, or 32 B | Wide-block Feistel + fold1d all-or-nothing bijection writing into `dst[:len(m)]` |
| `OrigamiAONTInv(dst, mp []byte, paramTag string, pkDigest *[32]byte, salt *[16]byte) error` | 16, 24, or 32 B | Exact inverse of `OrigamiAONT` writing into `dst[:len(mp)]` |
| `GF256Mul(a, b byte) byte` | GF(2^8) (1 B) | Constant-time multiplication in GF(2)[z] / (z^8 + z^4 + z^3 + z + 1) (`0x11B`) |
| `GF256Inv(a byte) byte` | GF(2^8) (1 B) | Constant-time inversion a^254 in GF(2^8) modulo `0x11B` (0 -> 0) |

---

### 6. Errors

| Error Variable | Trigger Condition |
| :--- | :--- |
| `ErrInvalidParamSet` | Unknown `ParamSet` value passed to polymorphic KEM functions |
| `ErrInvalidPublicKey` | Public key byte slice has wrong length or non-zero bits in the unused high bits of its final byte |
| `ErrInvalidSeedLength` | Secret seed (not 32 B) or encapsulation coins (not 32 / 40 / 48 B) has wrong length |
| `ErrInvalidCiphertext` | Ciphertext byte slice length does not match `OHQC1CiphertextSize`, `OHQC3CiphertextSize`, or `OHQC5CiphertextSize` (content tampers never return an error; they trigger constant-time implicit rejection) |
| `ErrInvalidAONTInput` | `OrigamiAONT` / `OrigamiAONTInv` called with `len(m)` not in {16, 24, 32}, `len(dst) < len(m)`, or `nil` `pkDigest`/`salt` |
| `ErrClosed` | `Decaps` or `DecapsInto` invoked on an `ExpandedSecretKey` handle after `Close()` |

---

### 7. Zeroization & Stack Hygiene Guarantees

1. **Zero-Allocation Value-Struct SHAKE256 Sponge:** All internal SHAKE256 calls run on a stack-allocated `shake256State` value struct scrubbed via `clear` + `runtime.KeepAlive`, avoiding external `sha3.Clone()` heap-escape copies.
2. **Pooled Scratch Arenas (0 allocs/op Hot Paths):** `kemScratchPool` and `polyMulPool` reuse polynomial, transcript, 6,400-byte 320-bit Floyd sampler stream, and Soft-Margin GMD-RS workspace buffers (top-2 Walsh margins, packed Batcher order words, and degree-2*delta errors-and-erasures polynomials) across calls and scrub every buffer prior to `sync.Pool.Put`.
3. **Sibling Stack-Frame & GPR Scrubbing:** Every portable kernel (`origamiPermute512PureGo`, `keccakF1600PureGo`, `polyMulModPureGo`, `fht128DecodePureGo`, `rsEncodePureGo`, `rsDecodeCTPureGo`, `gmdRSDecodeCTPureGo`) and composite KEM operation (`keygenCore`, `encapsParsedCore`, `decapsExpandedCore`) executes its body in a `//go:noinline` helper followed immediately by a sibling stack/GPR scrubber (`wipeKernelStack`, `wipeSoftwareStack`).
4. **Concurrency-Safe `Close()`:** `Close()` on `ExpandedSecretKey1`, `ExpandedSecretKey3`, `ExpandedSecretKey5`, and `ExpandedSecretKey` acquires an exclusive write lock, zeroes secret polynomials and seeds in place without mutating slice headers, and marks the handle closed.
5. **Canary-Verified Residue Tests:** `TestFusedKernelsLeaveNoSecretInFrame` (`ohqc_zeroize*_test.go`) verifies both positive and negative stack/SIMD/GPR canary controls across all supported execution tiers.

---

### 8. Usage Examples

```go
package main

import (
	"bytes"
	"fmt"

	"github.com/everanium/ohqc"
)

func main() {
	if err := ohqc.SelfTest(); err != nil {
		panic(err)
	}

	// Polymorphic ParamSet API across OHQC-1, OHQC-3, and OHQC-5
	for _, ps := range []ohqc.ParamSet{ohqc.OHQC1, ohqc.OHQC3, ohqc.OHQC5} {
		pkBytes, dkSeed, err := ohqc.KeyGen(ps)
		if err != nil {
			panic(err)
		}
		sk, err := ohqc.ExpandSecretKey(ps, dkSeed)
		if err != nil {
			panic(err)
		}
		ohqc.Zeroize(dkSeed)

		ct, ssEnc, err := ohqc.Encaps(ps, pkBytes)
		if err != nil {
			panic(err)
		}
		ssDec, err := sk.Decaps(ct)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s: ok=%v pk=%dB ct=%dB\n", ps, bytes.Equal(ssEnc, ssDec), len(pkBytes), len(ct))

		ohqc.Zeroize(ssEnc)
		ohqc.Zeroize(ssDec)
		sk.Close()
	}
}
```
