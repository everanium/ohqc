# Cryptanalytic, Algebraic, and Statistical Analysis of `ohqc`

This directory contains the reproducible mathematical, cryptanalytic, algebraic, and empirical verification suite for the three security categories of `ohqc` (`OHQC-1`, `OHQC-3`, and `OHQC-5`):

1. **Decryption Failure Rate (`DFR`) and Concatenated Code Soundness (`RS ∘ Dup_m-RM(1, 7)`):** Exact hypergeometric coordinate error rates, uniform-codeword Hadamard two-way tie-breaking (`1/2` failure probability on ties), and comparison of the independent-coordinate baseline (**Model 1**) against the fixed integer product sum model (**Model 2**, Bitzer et al., EUROCRYPT 2026).
2. **Classical and Quantum Information-Set Decoding (`ISD`) under Cyclic `DOOM`:** Finite-regime bit-operation and quantum-gate complexity across Key Recovery `[2n, n]` (`2 * omega`), Ciphertext `u`-only `[2n, n]` (`2 * omega_r`), and Ciphertext Joint `[2n + n1*n2, n + 8*k]` (`3 * omega_r`), covering Prange, odd-asymmetric Dumer, asymmetric-leaf `BJMM` / May-Ozerov, `MAGE-Stern` multilevel amortized Gaussian elimination (Carrier et al., ePrint 2026/1498), Grover-Prange, and four-list `KT17` quantum walks with shifted syndromes loaded into the fourth base list.
3. **`Origami-512` Permutation, Wide-Block `AONT`, Fixed-Point Sampler, and Binary Ring Arithmetic:** Exhaustive Klimov-Shamir single-cycle verification, 2-adic Hensel contraction and valuation jump `Delta_v2`, 512-bit and wide-block Strict Avalanche Criterion (`SAC`) matrices, exact rational total-variation bounds for the 192-bit Robert Floyd fixed-weight sampler, exhaustive Knuth 0-1 Principle proof of non-power-of-two Batcher odd-even merge sort, overflow-safe `GF(2)[X]/(X^n - 1)` Karatsuba and headroom Toom-3 verification, and cross-tier canonical Known-Answer Test (`KAT`) parity.

Every check in `analysis/run.py` prints its deterministic verification summary to standard output, cleans up all temporary C and Go build artifacts on exit, and verifies or records reference logs in `analysis/results/<check>.txt`.

## Results

| Claim, within the stated model | Result | Check |
|---|---|---|
| **A.** **Model 2 Decryption Failure Rate and Uniform-Codeword Tie-Breaking:** Conditioning on the exact integer product sum `sum_i (Z(x) * Z(r2))_i = omega * omega_r` via exponentially tilted generating functions reduces single-product weight variance `Var(omega(x * r2))` from `3035.4` to `1403.3` on `OHQC-1` (`6501.4 -> 3281.9` on `OHQC-3`, `10787.3 -> 5736.6` on `OHQC-5`) and truncated error variance `Var(omega(Trunc(e', ell)))` from `3991.3` to `2980.9` on `OHQC-1` (`8292.9 -> 6539.6` on `OHQC-3`, `13499.6 -> 10980.7` on `OHQC-5`); combined with the inner `Dup_m-RM(1, 7)` weight enumerator `A_w` counting two-way minimal-distance ties with exact factor `1/2` over uniformly distributed codewords, the concatenated `RS ∘ Dup_m-RM(1, 7)` upper bound evaluates to **`2^-127.9` (`< 2^-127`)** for `OHQC-1`, **`2^-196.4` (`< 2^-192`)** for `OHQC-3`, and **`2^-257.0` (`< 2^-256`)** for `OHQC-5` | holds | `dfr_model2`, `poly_check` |
| **B.** **Finite-Regime Classical and Quantum `ISD` Bounds under Cyclic `DOOM`:** On Key Recovery `[2n, n]` (`W = 2 * omega`, `M <= n` cyclic syndrome shifts), 1-level `Dumer` with odd split `p = (3, 2)` achieves `139.1 / 206.2 / 267.7` bits (`ExD`), while 2-level `BJMM` with asymmetric leaf weights `p = 5` (`(2, 2; 2, 1)`) balances the `M`-scaled fourth leaf to reach `136.3 / 203.3 / 264.8` bits (`ExD`, beating even-symmetric `BJMM-ExD` at `141.3..141.6 / 208.9..209.6 / 270.6..271.4` bits, whereas subtracting a conservative full `-log2(n)` linear shift penalty `BJMM-CnD` yields `128.6 / 194.9 / 255.9` bits), and `MAGE-Stern` multilevel pivot amortization yields `135.0 / 202.3 / 263.9` bits (`ExD`, `>= 128 / 192 / 256`); in the quantum setting, loading `M` shifted syndromes into the fourth `KT17` base list scales effective base list size by `M^(1/4)` and yields `76.2 / 110.6 / 142.2` quantum gate bits (`>= 64 / 96 / 128`), while Ciphertext Joint decoding `[2n + n1*n2, n + 8*k]` (`3 * omega_r`, `M = 1`) requires `144.3 / 211.2 / 274.2` classical bits and `83.9 / 118.2 / 150.7` quantum gate bits | holds | `isd_bounds` |
| **C.** **`Origami-512` Klimov-Shamir Single-Cycle Bijectivity, 2-Adic Contraction, and `SAC` Diffusion:** Over `w = 8` (`N = 256`), `128 / 128` odd constants `C` yield bijective `T_C(x) = x + (x^2 \| C) mod 2^8` (`0 / 128` even `C`) and `64 / 64` constants with `C mod 8 in {5, 7}` form a single transitive cycle of length `256` (`0 / 64` for `C mod 8 in {1, 3}`); all `128 / 128` `OHQC` `tstepConst` values satisfy `(C & 5) == 5` and exhibit exact cycle length `65,536` at `w = 16`; `TStep64Inv` satisfies `v2(x_t - x) >= t` across `t = 1..64` (`100%` exact 64-bit recovery at `t = 64`); `Fold1D` and `PairHyperplaneCrease` are strict involutions (`100%`) with thresholds clamped to `[2^62, 2^63)`, producing 2-adic valuation jumps `Delta_v2 = -63` (from bit `63`) and `Delta_v2 = -62` (from bit `62`); full `512 x 512` `OrigamiPermute512` and `128x128` / `192x192` / `256x256` `OrigamiAONT` `SAC` matrices converge to `meanHW = 0.4996 .. 0.5001` | holds | `origami_2adic` |
| **D.** **192-Bit Fixed-Point Sampler Total-Variation Bound and Knuth 0-1 Batcher Sorting Proof:** Exact rational arithmetic over `k = 0 .. omega - 1` proves that the 192-bit (`24 B` per index) Robert Floyd fixed-point sampler `floor(U_k * (n - omega + k + 1) / 2^192)` has single-vector total-variation distance `2^-174.33 .. 2^-171.55` (strictly below the analytic upper bound `2^-168.96 < 2^-168`, and `< 2^-169.96` across all three encryption vectors `(r1, r2, e)`), compared with `2^-14.42 .. 2^-11.54` (`1.01e-3` max pointwise bias) for 32-bit Sendrier-Lemire sampling; inductive block decomposition under Knuth's 0-1 Principle exhaustively proves that non-power-of-two Batcher odd-even merge sort sorts all `2^omega` `{0, 1}^omega` sequences (and hence all `omega!` permutations) across `omega in {67, 76, 101, 114, 132, 150}` | holds | `sampler_tv` |
| **E.** **Binary Cyclic Ring Irreducibility, Karatsuba / Toom-3 Headroom, `GF(2^8)` `RS`, and `100,000`-Trial `Dup-RM` Tie-Breaking:** For `n in {17669, 35851, 57637}`, `n` is prime with multiplicative order `ord_n(2) = n - 1` (`Phi_n(X)` irreducible over `GF(2)`); both multi-limb Karatsuba (`288 / 576` words, zero degree growth) and headroom Toom-3 (`94->96`, `188->192`, `302->304` words with exact `(1 + X)` division via `CLMUL(a, 0xFFFFFFFFFFFFFFFF)` + sign-bit carry) match schoolbook `GF(2)[X]/(X^n - 1)` multiplication bit-for-bit across `100%` of full-degree inputs (whereas unpadded `288->96->32` Toom-3 overflows `96` words on `~48%` and `32` words on `~77%` of random `OHQC-1` inputs); `GF(2^8)` modulo `0x11B` satisfies `ord(0x02) = 51` and `ord(0x03) = 255`; `g_1, g_3, g_5` match canonical roots `alpha^1 .. alpha^(2*delta)`; and `100,000` uniform-codeword `Dup_3-RM(1, 7)` trials at `p* = 0.344935` confirm observed block failure rate `~0.099%` (`~2^-10.0`, vs `~0.069% = 2^-10.5` when testing only the all-zero codeword) | holds | `poly_check` |
| **F.** **Cross-Tier Canonical `KAT` Reproduction, Implicit Rejection, and Public-Key Canonicality:** Across every hardware and portable dispatch tier in `AvailableTiers()`, `OrigamiPermute512`/`Inv`, `OrigamiDerive`, `OrigamiAONT`/`Inv`, `GF256Mul`/`GF256Inv`, and all six canonical `OHQC-1`, `OHQC-3`, and `OHQC-5` `KAT` vectors match reference `SHA-256(pk)`, `SHA-256(ct)`, and `ss` digests bit-for-bit, reject non-canonical public keys (`pk[len-1] & unusedMask != 0`) during `ParsePublicKey`, and produce exact deterministic implicit-rejection secrets across `u[0]`, non-canonical `u[uBytes-1]`, and `salt` tamper vectors | holds | `kat_summary` |
| **G.** **Reduced-Round `Origami-512` Differential, Linear, `Rotational-XOR`, Integral, and Exact 16-Round Word-Activity Audit:** As a defense-in-depth non-degeneracy audit (all `QROM` reductions rest solely on `SHAKE256`), full `512 x 512` `SAC` (`N = 1,024 / bit`) activates `100%` of `262,144` bit pairs at **`R = 2`** (`meanHW = 0.5000`, vs `0.0020..0.0066` on `MSB` flips for pure T-functions and `max |p - 0.5| = 0.5000` at `R = 2` without `BitRev64`/folds); threshold-straddling differentials (`tau_1d - 1 vs tau_1d`, `tau_pair - 1 vs tau_pair`), `130,816`-pair `BIC`, boomerang quartets (`0 / 16,384` returns), cross-constant `C_R(x) = P2_R^-1(P1_R(x))`, and `Lambda`-set integrals (`d in {4, 8, 12}`, `0 / 512` balanced bits) reach uniform noise from **`R = 2`** onward while `Rotational-XOR` symmetry breaks at **`R = 1`**; exact 255-state Tropical `DP` over the oracle-verified `ARX` word-activity hull (`7 / 16` tuples, `0` gap) proves **`26`** active 64-bit `S-unit`s (`50 / 46 / 44` for boomerang quartets), **`68`** differential `ADD64` gates, and **`45 / 46`** linear `ADD64` gates over `16` rounds, with trivial `S_8` lane-automorphism group (`|Aut| = 1 / 40,320`) and `GF(2)` constant rank `16 / 16` | holds | `origami_reduced_round` |

---

### A. Decryption Failure Rate (`Model 1` vs `Model 2`) and Uniform-Codeword Tie-Breaking

In `OHQC`, decryption computes `w = v ⊕ Trunc(u * y, ell) = Encode(mp) ⊕ Trunc(e', ell)` where `e' = x * r2 ⊕ r1 * y ⊕ e` in `GF(2)[X] / (X^n - 1)` with fixed weights `omega(x) = omega(y) = omega` and `omega(r1) = omega(r2) = omega(e) = omega_r`. Lifting `x` and `r2` to `{0, 1}` polynomials in `Z[X] / (X^n - 1)`, each coordinate of `Z(x) * Z(r2)` follows `Hypergeometric(n, omega, omega_r)`, yielding odd-overlap probability `p_tilde` and exact marginal bit-error probability `p*`.

Check `dfr_model2` (`py/dfr_model2.py`, `results/dfr_model2.txt`) evaluates both inner-decoder tie-breaking and global coordinate correlation:

1. **Uniform-Codeword Two-Way Tie-Breaking (`Dup_m-RM(1, 7)`):** Under smallest-index Hadamard peak selection (`FindPeaks`), an error pattern `e_blk` at equal minimal Hamming distance from the transmitted codeword `c` and a second codeword `c'` (`|T(y)| = 2`) decodes to the smaller index, succeeding with exact probability `1/2` when `c` is uniformly distributed over the `256` inner codewords (guaranteed by surjectivity of each Reed-Solomon coordinate over uniform `mp = OrigamiAONT(m)`). Omitting `w = d_i / 2` tie patterns (`thr = d_i / 2 + 1`) undercounts inner symbol error probability (`2^-10.39` vs observed `~2^-10.05` on `OHQC-1`).
2. **Model 1 vs Model 2 Global Error Weight Distribution:** Over `Z`, the identity `sum_(i=0..n-1) (Z(x) * Z(r2))_i = omega * omega_r` holds deterministically for every fixed-weight pair `(x, r2)`, inducing negative correlation across coordinates. Using per-weight exponential tilting `z -> exp(tau_m) * z` to evaluate `[z^(omega * omega_r)] O(z)^m E(z)^(n - m)` without floating-point underflow, followed by exact hypergeometric radial convolutions, truncation of `ell = n - n1 * n2` high bits, and multi-tilted generating-function evaluation over `n1` blocks, `dfr_model2` reproduces:

| Profile | Exact `p*` | `Var(x*r2)` (`M1 -> M2`) | Truncated `Var` (`M1 -> M2`) | Inner `pi` (`1/2` ties) | `Model 1` `DFR` | `Model 2` `DFR` | Security Ceiling |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`OHQC-1`** | `0.344935` | `3035.4 -> 1403.3` | `3991.3 -> 2980.9` | `2^-9.82` | `2^-117.36` | **`2^-127.9`** | `< 2^-127` |
| **`OHQC-3`** | `0.363566` | `6501.4 -> 3281.9` | `8292.9 -> 6539.6` | `2^-13.65` | `2^-185.61` | **`2^-196.4`** | `< 2^-192` |
| **`OHQC-5`** | `0.374973` | `10787.3 -> 5736.6` | `13499.6 -> 10980.7` | `2^-10.72` | `2^-242.36` | **`2^-257.0`** | `< 2^-256` |

---

### B. Classical and Quantum Information-Set Decoding (`ISD`) under Cyclic `DOOM`

Check `isd_bounds` (`py/isd_doom_bounds.py`, `results/isd_bounds.txt`) evaluates finite-regime classical bit-operation complexity (including `M4RI` Gaussian elimination and list merge costs) and quantum gate complexity across all three syndrome decoding targets:

1. **Asymmetric Tree Splits under Cyclic `DOOM` (`M <= n`):** For quasi-cyclic syndromes (`s = x ⊕ h * y` and `u = r1 ⊕ h * r2`), an attacker may load `M <= n` cyclic shifts of the target syndrome into a single right-hand leaf list. Restricting `BJMM` to even `p` and symmetric leaf weights `(p2, p2, p2, p2)` leaves a `log2(n) = 14.1 .. 15.8`-bit list imbalance on the fourth leaf and makes even-symmetric `BJMM` (`141.6 / 209.6 / 271.4` bits) appear weaker than 1-level `Dumer` with odd split `p = (3, 2)` (`139.1 / 206.2 / 267.7` bits). Allowing odd total weight `p = 5` and asymmetric leaves `(2, 2; 2, 1)` absorbs `M = n` onto the weight-1 leaf (`cb(k2, 1) + log2(n) ≈ cb(k1, 2)`), restoring monotonicity (`136.3 / 203.3 / 264.8` bits).
2. **Multilevel Amortized Gaussian Elimination (`MAGE-Stern`):** Reusing partial Gaussian elimination pivots across sibling leaves in a multilevel tree (Carrier, Hatey, Luzzi, Tillich, ePrint 2026/1498) amortizes the `~39.1 .. 44.1`-bit per-iteration `M4RI` floor and reduces classical Key Recovery cost by `~1.3 .. 4.1` bits relative to unamortized `Dumer`/`BJMM` (`135.0 / 202.3 / 263.9` bits, preserving positive margin above `128 / 192 / 256` bits).
3. **Four-List Quantum Walk (`KT17`) with Shifted Syndromes:** In Kachigar-Tillich 2017 (`KT17`) `MNRS` quantum walks, achieving an outer-loop Grover speedup of `M^(1/2)` requires loading all `M` shifted syndromes into the fourth base list inside the quantum walk, scaling the geometric-mean base list size by `L2_eff = L2 * M^(1/4)` (`76.2 / 110.6 / 142.2` quantum gate bits, `+1.4 .. +2.8` bits higher than an inconsistent calculation that subtracts `0.5 * log2(M)` from the outer loop while keeping `L2` at `M = 1`).

| Profile | Target | `Dumer` `ExD` (`p=(3,2)`) | `BJMM-Asym` `ExD` (`(2,2;2,1)`) | `MAGE-Stern` `ExD` | `KT17` Quantum (`ExD`) | Joint `CT` (`BJMM` / `MAGE` / `KT17`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`OHQC-1`** | `128` cl / `64` q | `139.1b` | `136.3b` | **`135.0b`** | **`76.2b`** | `146.5b` / `144.3b` / `83.9b` |
| **`OHQC-3`** | `192` cl / `96` q | `206.2b` | `203.3b` | **`202.3b`** | **`110.6b`** | `212.8b` / `211.2b` / `118.2b` |
| **`OHQC-5`** | `256` cl / `128` q | `267.7b` | `264.8b` | **`263.9b`** | **`142.2b`** | `275.7b` / `274.2b` / `150.7b` |

**Note on `BJMM-ExD` vs. `BJMM-CnD` accounting:** For direct comparison with standard 2-level `BJMM` `DOOM` accounting, applying Sendrier's proven `sqrt(n)` (`-0.5 * log2(n)`) syndrome-shift speedup to unconstrained 2-level `BJMM` yields `BJMM-ExD` = `141.3 / 208.9 / 270.6` bits, whereas subtracting a conservative full `-log2(n)` linear shift penalty yields `BJMM-CnD` = `128.6 / 194.9 / 255.9` bits.

---

### C. `Origami-512` Bijectivity, 2-Adic Contraction, and `SAC` Matrices

Check `origami_2adic` (`py/origami_bijection_2adic.py`, `results/origami_2adic.txt`) verifies the algebraic invertibility and differential/avalanche properties of the 16-round 512-bit `OrigamiPermute512` permutation, `OrigamiAONT`, and `OrigamiAcc`:

- **Klimov-Shamir Single-Cycle Condition:** `T_C(x) = (x + ((x * x) | C)) mod 2^w` is bijective iff `C` is odd (`128 / 128` at `w = 8`) and forms a single cycle of length `2^w` iff `C mod 8 in {5, 7}` (`(C & 5) == 5`, verified exhaustively on `64 / 64` constants at `w = 8` and all `128 / 128` `OHQC` `tstepConst` values at `w = 16`).
- **2-Adic Hensel Contraction (`TStep64Inv`):** Because `a ≡ b (mod 2^t)` implies `a^2 ≡ b^2 (mod 2^(t+1))` for `t >= 1` and `((x^2) | C) ≡ 1 (mod 2)` for odd `C`, iterating `x_(t+1) = (y - ((x_t^2) | C)) mod 2^64` from `x_0 = 0` satisfies `v2(x_t - x) >= t` at every step `t = 1..64`, recovering the unique 64-bit preimage in exactly 64 constant-time steps.
- **2-Adic Valuation Jump (`Delta_v2`) and Involutions:** Combining `TStep64` with `BitRev64`, lane rotations, and clamped reflections `Fold1D` and `PairHyperplaneCrease` (`tau in [2^62, 2^63)`) maps high-bit perturbations (`v2 = 63` or `62`, which are invariant in low bits under pure T-functions) directly into bit `0` or `1` (`Delta_v2 = -63` and `-62`), achieving full 512-bit diffusion (`meanHW = 0.500`) within 2 to 3 rounds.

---

### D. 192-Bit Fixed-Point Robert Floyd Sampler and Knuth 0-1 Batcher Proof

Check `sampler_tv` (`py/sampler_tv_bound.py`, `results/sampler_tv.txt`) proves both statistical uniformity and deterministic support-sorting correctness for `sampleFixedWeightCT`:

1. **Exact Rational Total-Variation Distance:** For step `k` (`0 <= k < omega`) with interval size `M_k = n - omega + k + 1` and `r_k = 2^192 mod M_k`, `MultiplyHigh192(U_k, M_k)` deviates from `Uniform({0 .. M_k - 1})` by exact total-variation distance `r_k * (M_k - r_k) / (M_k * 2^192) <= M_k / 2^194`. Summing exact fractions over `k = 0 .. omega - 1` gives `Delta_TV = 2^-174.33 .. 2^-171.55` (`< 2^-168` analytic bound), eliminating the `2^-14.42 .. 2^-11.54` bias of 32-bit multiply-shift sampling.
2. **Exhaustive Knuth 0-1 Principle Proof (`omega in {67, 76, 101, 114, 132, 150}`):** At each outer merge stage `p = 1, 2, 4, ...` of iterative non-power-of-two Batcher odd-even merge sort, all comparators act strictly inside disjoint wire blocks `[2*p*b .. min(n, 2*p*(b+1)) - 1]` whose left half (`n_L <= p`) and right half (`n_R <= p`) are already sorted by stages `< p`. Verifying all `(n_L + 1) * (n_R + 1)` binary vectors `0^a 1^(n_L - a) || 0^b 1^(n_R - b)` across every block and stage proves sorting correctness on all `2^omega` `{0, 1}^omega` inputs (`698` comparators / depth `28` at `omega = 67` up to `2,110` comparators / depth `36` at `omega = 150`).

---

### E. C99 Cyclic Ring, Headroom Toom-3, `GF(2^8)` `RS`, and Go `KAT` Verification

- **Check `poly_check` (`c/gf2_poly_check.c`, `results/poly_check.txt`):** Verifies primality and `ord_n(2) = n - 1` for `n in {17669, 35851, 57637}`; confirms `100%` bit-for-bit equality between schoolbook `GF(2)[X]/(X^n - 1)` multiplication, multi-limb Karatsuba (`288 / 576` words), and headroom Toom-3 (`94->96`, `188->192`, `302->304` words); exhaustively checks `GF(2^8)` (`0x11B`, `alpha = 0x03`), `RS` generators `g_1, g_3, g_5`, and constant-time Berlekamp-Massey + Chien + Forney decoding; and runs `100,000` random-codeword `Dup_m-RM(1, 7)` FHT trials per parameter set.
- **Check `kat_summary` (`go/main.go`, `results/kat_summary.txt`):** Runs `ohqc.SelfTest()` and verifies all low-level primitives, all six canonical `OHQC-1/3/5` `KAT` vectors, non-canonical `pk` rejection, and implicit-rejection tamper vectors across every execution tier in `ohqc.AvailableTiers()`.

---

### G. Reduced-Round Differential, Linear, `Rotational-XOR`, Integral, and Structural Audit of `Origami-512`

All `QROM` `IND-CCA2` reductions of `OHQC` and `OHQC-OML` anchor strictly to `SHAKE256` and place zero cryptographic hardness assumptions on `Origami-512` (which acts in parallel via `XOR` inside `OrigamiDerive`, as a `SHAKE256`-keyed wide-block `Feistel` transform in `OrigamiAONT`, and as an ephemerally keyed second comparison accumulator in `OrigamiAcc`). Check `origami_reduced_round` (`results/origami_reduced_round.txt`) evaluates whether `Origami-512` exhibits any reduced-round differential, linear, rotational, boomerang, integral, or symmetry degeneracy across `R = 1..16` rounds:

1. **Reduced-Round `512 x 512` `SAC` and Structural Ablations (`R = 1..6`, `N = 1,024` per input bit):** Pure `TStep64` + `XOR` mixing leaves `MSB` perturbations trapped in `1.0..3.4` of `512` bits (`meanHW = 0.0020..0.0066`) through `R = 6` due to monotonic `LSB -> MSB` 2-adic propagation (`v2(T(x) - T(x')) >= v2(x - x')`), and omitting `BitRev64`/reflections (`TStep64 + laneRot + ARX`) still leaves deterministic unreached cells (`max |p - 0.5| = 0.5000`) at `R = 2`. Full `Origami-512` activates `100.00%` (`262,144 / 262,144`) of `SAC` cells by **`R = 2`** (`meanHW = 0.50001`, `max |p - 0.5| <= 0.0781` at `N = 1,024`).
2. **Crease-Threshold Differentials and `130,816`-Pair `BIC` (`R = 1..5`, `N = 16,384`):** Exact round-0 pre-fold inversion crafts input pairs landing directly astride the reflection thresholds `tau_1d[0] - 1` vs `tau_1d[0]` (`Fold1D`) and `a + b = tau_pair[0] - 1` vs `tau_pair[0]` (`PairHyperplaneCrease`) alongside `LSB-0` and `MSB-63` flips. All four differential classes reach `meanHW = 0.4998..0.5004` (`maxBias <= 0.0145`) at **`R = 2`**, and pairwise `BIC` across all `512 * 511 / 2 = 130,816` output bit pairs drops to `mean |Pr[dy_j ⊕ dy_k = 1] - 0.5| = 0.0031` (`max <= 0.0195`) from **`R = 2`** onward.
3. **`Rotational-XOR`, Boomerang Quartets, Cross-Constant `C_R`, and `Lambda`-Set Integrals:** Asymmetric NUMS thresholds (`tau_1d`, `tau_pair`), `BitRev64`, and round constants break `Rotational-XOR` symmetry `(x, rotl64(x, gamma))` for `gamma in {1, 8, 16, 32}` at **`R = 1`** (`meanHW = 0.4996..0.4999`, `maxBias <= 0.0152`, vs `maxBias = 0.5000` at `R = 1` and `0.3010..0.4977` at `R = 2` on an uncreased `Pure-ARX` control). Boomerang quartet return (`0 / 16,384` exact returns, `meanHD = 0.4999`, `minHD >= 210 / 512`), cross-constant forward-backward composition `C_R(x) = P2_R^-1(P1_R(x))` between round-constant halves `0..7` and `8..15` (`SAC = 0.4999`, `maxBias <= 0.0132`), and higher-order `Lambda`-set zero-sum integrals of dimensions `d in {4, 8, 12}` (`16`, `256`, and `4,096` texts across `32` cosets: **`0 / 512`** balanced bits for both `LSB` and `MSB` cubes vs `512 / 512` on `Pure-TFunc` `MSB` cubes) all reach uniform sample behavior from **`R = 2`** onward.
4. **Scaled `w = 8` `S-Unit` Spectrum (2-Bit `LSB` Affine Caveat) and Exact 16-Round Word-Activity Lower Bounds:** In `TStep(u) = u + ((u^2) | C)` with `(C & 5) == 5`, output bits `0` (`u_0 ⊕ 1`) and `1` (`u_1 ⊕ u_0 ⊕ C_1`) are `GF(2)`-affine, while `Fold1D(v, tau)` (`tau in [2^(w-2), 2^(w-1))`) acts identically on `MSB` `v_(w-1)` and affinely below `v2(tau)`. Consequently, an **isolated** single-lane `S-unit` whose `laneRot` places those 2 bits outside the active `Fold1D` borrow bits (such as `laneRot[0] = 0`) exhibits a 1-bit transition with `DDT / |LAT| = 256 / 256` (`|cor| = 1`) at `w = 8` (`132..232 / 256` when rotated into `[v2(tau) .. w - 2]`), which is subsequently broken across rounds by `PairHyperplaneCrease`, three stages of `ADD64` carry chains with odd rotations, and next-round `BitRev64`. Word-level active-component counts are therefore reported strictly as **structural diffusion lower bounds** rather than multiplied by independent per-S-box probabilities. Over the exhaustively verified 1-step `ARX` word-activity hull (`7 / 16` realizable binary tuples, `0` hull gap), exact 255-state Tropical dynamic programming across `R = 1..16` proves (with `0` heuristic window gap under both unconstrained adversarial crease-crossing `swap != swap'` and coherent crease `swap == swap'`):

| Rounds | `R=1` | `R=2` | `R=3` | `R=4` | `R=6` | `R=8` | `R=10` | `R=12` | `R=14` | `R=16` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Diff / Lin Active 64-Bit `S-Units` (`Free` & `Coh`)** | `1` | `2` | `5` | `6` | `10` | `13` | `16` | `20` | `23` | **`26`** |
| **Diff Active `ADD64` Gates (`Free` & `Coh`)** | `3` | `7` | `13` | `16` | `26` | `33` | `42` | `52` | `59` | **`68`** |
| **Lin Dual Active `ADD64` Gates (`Free / Coh`)** | `0 / 0` | `3 / 3` | `6 / 7` | `9 / 10` | `15 / 16` | `21 / 22` | `27 / 28` | `33 / 34` | `39 / 40` | **`45 / 46`** |
| **Boomerang Quartet `S-Units` (`Strict / R-1 / R-2`)** | — | — | — | `8 / 6 / 4` | `16 / 14 / 8` | `24 / 20 / 16` | — | `36 / 34 / 30` | — | **`50 / 46 / 44`** |

5. **Lane-Permutation Automorphism Group and Constant Independence:** Exhaustive evaluation over all `|S_8| = 40,320` lane permutations confirms that the constant-free round has trivial lane-permutation automorphism group (`|Aut| = 1`, identity only), and all sixteen `512`-bit `ROUND_CONST` and `TSTEP_CONST` round vectors have full `GF(2)` rank **`16 / 16`** (`ROUND_CONST` pairwise Hamming distance `227..291`, `mean = 255.80 / 512`).

---

## Reproducing

### Dependencies

Go at the version in `go.mod`, Python 3.9 or later with `numpy`, and a C99 compiler (`cc`) with `make`.

### Running

```
python3 analysis/run.py                             # run all 7 checks and verify/write results/*.txt
python3 analysis/run.py list                        # list all checks with expected run times
python3 analysis/run.py all --quick                 # run every check with reduced grids (~30 s)
python3 analysis/run.py all --record                # regenerate analysis/results/*.txt (~90 s)
python3 analysis/run.py <check> [--quick] [--record]
python3 analysis/run.py clean                       # remove temporary build directory if present
```

Run from the module root. Temporary binaries compiled during `poly_check` and `kat_summary` are placed in `analysis/build/` and automatically deleted upon completion so the repository working tree remains clean.

| Directory | Contents |
|---|---|
| `py/` | Model 1/2 `DFR` & tie-breaking verifier (`dfr_model2.py`), classical/quantum `ISD` & `DOOM` bound calculator (`isd_doom_bounds.py`), `Origami-512` 2-adic & `SAC` verifier (`origami_bijection_2adic.py`), 192-bit Floyd `TV` & Knuth 0-1 Batcher verifier (`sampler_tv_bound.py`), and reduced-round `Origami-512` `SAC`/`BIC`/`RX`/boomerang/integral & 16-round Tropical `DP` verifier (`origami_reduced_round.py`) |
| `c/` | Portable C99 `GF(2)[X]/(X^n - 1)` Karatsuba/Toom-3, `GF(2^8)`, Reed-Solomon, and `100,000`-trial `Dup_m-RM(1, 7)` tie-breaking verifier (`gf2_poly_check.c`, `Makefile`) |
| `go/` | Cross-tier Go `KAT`, tamper implicit-rejection, and canonicality runner (`main.go`) |
| `results/` | Deterministic reference logs (`dfr_model2.txt`, `isd_bounds.txt`, `origami_2adic.txt`, `sampler_tv.txt`, `poly_check.txt`, `kat_summary.txt`, `origami_reduced_round.txt`) |
