# Cryptanalytic, Algebraic, and Statistical Analysis of `ohqc`

This directory contains the reproducible mathematical, cryptanalytic, algebraic, and empirical verification suite for the three security categories of `ohqc` (OHQC-1, OHQC-3, and OHQC-5 under elevated max-key / quantum-balanced OHQC-M weights (73 / 76, 76), (109 / 116, 116), and (141 / 152, 152) at zero wire-byte overhead relative to FIPS 207 HQC):

1. **Certified Soft-Margin GMD-RS Decryption Failure Rate (DFR) and Coset Equivariance (RS + Dup_m-RM(1, 7)):** Exact hypergeometric coordinate error rates, uniform-codeword Hadamard two-way tie-breaking (1/2 failure probability on ties), Strassen 1D total-order stochastic-dominance single-block margin distributions across all 97 (m = 3) and 161 (m = 5) exact uncoarsened margin buckets, 5-contour boosted gauge-rescaled ldexp complex Cauchy contour integration with strict one-sided IEEE-754 tail cushion over the fixed integer product sum model (**Model 2**, Bitzer et al., EUROCRYPT 2026), global concatenated Maximum-Likelihood displacement union bounds, and machine-verified coset equivariance of inner Top-2 margins and full Soft-Margin GMD-RS decoding.
2. **Classical and Quantum Information-Set Decoding (ISD) under Cyclic DOOM:** Finite-regime bit-operation and quantum-gate complexity for OHQC-M vs FIPS 207 HQC at zero wire-byte overhead across Key Recovery [2n, n] (2 * omega), Ciphertext u-only [2n, n] (2 * omega_r), and Ciphertext Joint [2n + n1 * n2, n + 8 * k] (3 * omega_r), covering Canto Torres-Sendrier sub-linear weight convergence, Prange, odd-asymmetric Dumer, asymmetric-leaf 2-level and 3-level BJMM, physical memory-access latency models (O(1), log M, cube-root M^(1/3) 3D mesh routing), MAGE-Stern multilevel amortized Gaussian elimination (Carrier et al., ePrint 2026/1498), Grover-Prange, and four-list KT17 quantum walks with shifted syndromes loaded into the fourth base list.
3. **Origami-512 Permutation, Wide-Block AONT, 320-Bit Fixed-Point Sampler, and Binary Ring Arithmetic:** Exhaustive Klimov-Shamir single-cycle verification, 2-adic Hensel contraction and valuation jump Delta_v2, 512-bit and wide-block Strict Avalanche Criterion (SAC) matrices, reduced-round differential/linear/rotational/boomerang/integral and exact 16-round Tropical DP word-activity audits, exact rational total-variation bounds for the 320-bit division-free Robert Floyd fixed-weight sampler (< 2^-296), exhaustive Knuth 0-1 Principle proof of non-power-of-two Batcher odd-even merge sort across both GMD-RS block lengths and OHQC-M support weights, overflow-safe GF(2)[X]/(X^n - 1) Karatsuba and headroom Toom-3 verification, and cross-tier canonical Known-Answer Test (KAT) parity.

Every check in `analysis/run.py` prints its deterministic verification summary to standard output, cleans up all temporary C and Go build artifacts on exit, and verifies or records reference logs in `analysis/results/`.

## Results

| Claim, within the stated model | Result | Check |
|---|---|---|
| **A.** **Certified Soft-Margin GMD-RS Model 2 Decryption Failure Rate and Coset Equivariance:** Conditioning on sum_i (Z(x) * Z(r2))_i = omega * omega_r under OHQC-M weights (73 / 76, 109 / 116, 141 / 152) reduces single-product weight variance Var(omega(x * r2)) from 3172.6 to 1569.0 on OHQC-1 (6795.5 -> 3679.8 on OHQC-3, 11177.9 -> 6297.6 on OHQC-5) and truncated error variance Var(omega(Trunc(e', ell))) from 4071.4 to 3177.8 on OHQC-1 (8442.9 -> 6949.8 on OHQC-3, 13683.4 -> 11512.8 on OHQC-5); integrating the exact 97 / 161 uncoarsened Strassen stochastic-dominance margin PMFs via 5-contour boosted ldexp complex Cauchy contour integration (112 Fourier modes, strict one-sided IEEE-754 Cauchy tail cushion) across the full even erasure schedule s in {0, 2, ..., 2 * delta} (16 / 17 / 30 trials) and adding the global concatenated Maximum-Likelihood displacement union bound P_ML_disp <= 2^-256.94 / 2^-293.12 / 2^-485.76 certifies Model 2 DFR <= **2^-138.52 (< 2^-128)** for OHQC-1, **2^-204.57 (< 2^-192)** for OHQC-3, and **2^-263.31 (< 2^-256)** for OHQC-5, with 100% machine-verified coset equivariance Decode(C(m) ⊕ e') = m ⊕ Decode(e') | holds | `dfr_model2`, `poly_check` |
| **B.** **Finite-Regime Classical and Quantum ISD Bounds under Cyclic DOOM (OHQC-M vs FIPS 207 HQC):** At identical ring primes and wire sizes (0 extra bytes), elevated OHQC-M weights (73 / 76, 109 / 116, 141 / 152) yield Key Recovery [2n, n] (W = 2 * omega, M <= n) complexity of **147.8 / 218.9 / 282.4 bits** under 2-level asymmetric BJMM ((2, 2; 2, 1)) and **146.7 / 218.1 / 281.7 bits** under MAGE-Stern (+11.7 / +15.8 / +17.8 Key-Recovery bits over FIPS 207 HQC at 135.0 / 202.3 / 263.9 MAGE-Stern bits; 152.2 / 224.1 / 288.2 bits under cube-root M^(1/3) 3D mesh memory routing; and 81.6 / 118.1 / 150.7 quantum gate bits under four-list KT17), raising minimum KEM bottleneck security across Key Recovery, Ciphertext Joint, and Ciphertext u-only by **+9.28 / +12.36 / +13.78 classical MAGE-Stern bits** (+10.20 / +12.88 / +14.56 BJMM bits; **623x / 5,263x / 14,048x** work factor) and **+5.42 / +7.49 / +8.56 quantum gate bits** | holds | `isd_bounds` |
| **C.** **Origami-512 Klimov-Shamir Single-Cycle Bijectivity, 2-Adic Contraction, and SAC Diffusion:** Over w = 8 (N = 256), 128 / 128 odd constants C yield bijective T_C(x) = x + (x^2 \| C) mod 2^8 (0 / 128 even C) and 64 / 64 constants with C mod 8 in {5, 7} form a single transitive cycle of length 256 (0 / 64 for C mod 8 in {1, 3}); all 128 / 128 OHQC `tstepConst` values satisfy `(C & 5) == 5` and exhibit exact cycle length 65,536 at w = 16; `TStep64Inv` satisfies v2(x_t - x) >= t across t = 1..64 (100% exact 64-bit recovery at t = 64); `Fold1D` and `PairHyperplaneCrease` are strict involutions (100%) with thresholds clamped to [2^62, 2^63), producing 2-adic valuation jumps Delta_v2 = -63 (from bit 63) and Delta_v2 = -62 (from bit 62); full 512 x 512 `OrigamiPermute512` and 128x128 / 192x192 / 256x256 `OrigamiAONT` SAC matrices converge to meanHW = 0.4993..0.5002 | holds | `origami_2adic` |
| **D.** **320-Bit Fixed-Point Sampler Total-Variation Bound and Knuth 0-1 Batcher Sorting Proof:** Exact rational arithmetic over k = 0..omega - 1 proves that the 320-bit (40 B per index) division-free Robert Floyd fixed-point sampler floor(U_k * (n - omega + k + 1) / 2^320) (`multiplyHigh320` / `multiply_high_320`) has single-vector total-variation distance **2^-302.30..2^-299.61** (strictly below the analytic upper bound **2^-296.94 < 2^-296**, and joint 3-vector encryption TV distance **2^-298.03 < 2^-296** across (r1, r2, e)), compared with 2^-174.22..2^-171.53 for 192-bit sampling and 2^-14.30..2^-11.53 (1.02e-3 max pointwise bias) for 32-bit Sendrier-Lemire sampling; inductive block decomposition under Knuth's 0-1 Principle exhaustively proves that non-power-of-two Batcher odd-even merge sort sorts all 2^N {0, 1}^N sequences (and hence all N! permutations) across all GMD-RS block lengths and OHQC-M weights N in {46, 56, 73, 76, 90, 109, 116, 141, 152} | holds | `sampler_tv` |
| **E.** **Binary Cyclic Ring Irreducibility, Karatsuba / Toom-3 Headroom, GF(2^8) RS, and 100,000-Trial Dup-RM Top-2 Soft-Margin Equivariance:** For n in {17669, 35851, 57637}, n is prime with multiplicative order ord_n(2) = n - 1 (Phi_n(X) irreducible over GF(2)); both multi-limb Karatsuba (288 / 576 words, zero degree growth) and headroom Toom-3 (94->96, 188->192, 302->304 words with exact (1 + X) division via carry-less multiply by `0xFFFFFFFFFFFFFFFF` + sign-bit carry) match schoolbook GF(2)[X]/(X^n - 1) multiplication bit-for-bit across 100% of full-degree inputs (whereas unpadded 288->96->32 Toom-3 overflows 96 words on 51.4% and 32 words on 73.3% of random OHQC-1 inputs); GF(2^8) modulo `0x11B` satisfies ord(`0x02`) = 51 and ord(`0x03`) = 255; g_1, g_3, g_5 match canonical roots alpha^1..alpha^(2 * delta); and 300,000 uniform-codeword Dup_m-RM(1, 7) trials across OHQC-1/3/5 confirm 100% coset equivariance of both decoded bytes and Top-2 soft reliability margins (margin = 0 iff peak multiplicity >= 2) | holds | `poly_check` |
| **F.** **Cross-Tier Canonical KAT Reproduction, Implicit Rejection, and Public-Key Canonicality:** Across every hardware and portable dispatch tier in `AvailableTiers()`, `OrigamiPermute512` / `OrigamiPermute512Inv`, `OrigamiDerive`, `OrigamiAONT` / `OrigamiAONTInv`, `GF256Mul` / `GF256Inv`, and all six canonical OHQC-1, OHQC-3, and OHQC-5 KAT vectors match reference SHA-256(pk), SHA-256(ct), and ss digests bit-for-bit, reject non-canonical public keys (`pk[len-1] & unusedMask != 0`) during `ParsePublicKey`, and produce exact deterministic implicit-rejection secrets across u[0], non-canonical u[uBytes-1], and salt tamper vectors | holds | `kat_summary` |
| **G.** **Reduced-Round Origami-512 Differential, Linear, Rotational-XOR, Integral, and Exact 16-Round Word-Activity Audit:** As a defense-in-depth non-degeneracy audit (all QROM reductions rest solely on SHAKE256), full 512 x 512 SAC (N = 1,024 / bit) activates 100% of 262,144 bit pairs at **R = 2** (meanHW = 0.5000, vs 0.0020..0.0066 on MSB flips for pure T-functions and max \|p - 0.5\| = 0.5000 at R = 2 without `BitRev64`/folds); threshold-straddling differentials (tau_1d - 1 vs tau_1d, tau_pair - 1 vs tau_pair), 130,816-pair BIC, boomerang quartets (0 / 16,384 returns), cross-constant C_R(x) = P2_R^-1(P1_R(x)), and Lambda-set integrals (d in {4, 8, 12}, 0 / 512 balanced bits) reach uniform noise from **R = 2** onward while Rotational-XOR symmetry breaks at **R = 1**; exact 255-state Tropical DP over the oracle-verified ARX word-activity hull (7 / 16 tuples, 0 gap) proves **26** active 64-bit S-units (50 / 46 / 44 for boomerang quartets), **68** differential ADD64 gates, and **45 / 46** linear ADD64 gates over 16 rounds, with trivial S_8 lane-automorphism group (\|Aut\| = 1 / 40,320) and GF(2) constant rank 16 / 16 | holds | `origami_reduced_round` |

---

### A. Certified Soft-Margin GMD-RS Decryption Failure Rate (Model 2) and Coset Equivariance

In OHQC, decryption computes w = v ⊕ Trunc(u * y, ell) = Encode(mp) ⊕ Trunc(e', ell) where e' = x * r2 ⊕ r1 * y ⊕ e in GF(2)[X] / (X^n - 1) with OHQC-M weights omega(x) = omega(y) = omega in {73, 109, 141} and omega(r1) = omega(r2) = omega(e) = omega_r in {76, 116, 152}. Lifting x and r2 to {0, 1} polynomials in Z[X] / (X^n - 1), each coordinate of Z(x) * Z(r2) follows Hypergeometric(n, omega, omega_r), yielding odd-overlap probability p_tilde and exact marginal bit-error probability p*.

For each of the n1 inner Dup_m-RM(1, 7) blocks, `FHT128Decode` extracts both the syndrome-tie-broken hard byte rx[u] and the multiplicity-preserving Top-2 soft Walsh reliability margin margin[u] = |H[u_max]| - |H[u_second]| (automatically 0 on any 2-way or multi-way peak tie). Outer decoding (`GMDRSDecodeCT`) packs order[u] = (margin[u] << 16) | (u << 8) | alpha^u at public index u, sorts via a constant-time Batcher odd-even merge network (zero secret memory lookups), executes Modified-Syndrome Errors-and-Erasures Reed-Solomon decoding across the complete even erasure schedule s in {0, 2, 4, ..., 2 * delta} (16 / 17 / 30 trials), and selects among valid trial candidates mp^(s) the candidate minimizing exact binary concatenated Hamming distance d_H(w, Encode(mp^(s))) via constant-time forward re-encoding and SIMD/SWAR popcount (strict less-than tie-break toward smaller s).

Check `dfr_model2` (`py/dfr_model2.py`, `results/dfr_model2.txt`) certifies two-term Model 2 DFR soundness P_DFR <= P_Forney_fail + P_ML_disp and machine-verifies coset equivariance:

1. **Strassen 1D Stochastic-Dominance Soft-Margin PMFs (97 / 161 Exact Uncoarsened Buckets):** Under the monotone GMD badness total order (err = 1, high margin) > (err = 1, low margin) > (err = 0, low margin) > (err = 0, high margin), bounding S_err(mu) = P(err, half_margin >= mu) and F_ok(mu) = P(ok, half_margin <= mu) via Proposition 6.1.4 and Lemma 6.2 yields a dominating 1D single-block distribution across all 97 (m = 3) and 161 (m = 5) exact uncoarsened margin buckets without Monte Carlo or Walsh-lane independence assumptions.
2. **5-Contour Boosted Complex Cauchy Integration with Strict IEEE-754 Tail Cushion:** Over Bitzer et al. (EUROCRYPT 2026) Model 2 truncated error weights P_M2(wt(e_trunc) = u), 5-contour (3-contour in `--quick`) gauge-rescaled ldexp complex Cauchy contour integration across 112 Fourier modes with a strict one-sided IEEE-754 Cauchy upper-bound cushion extracts P_Forney_fail(wt = u) (the probability that no even erasure trial s in {0, 2, ..., 2 * delta} satisfies 2 * t_err(s) + s <= 2 * delta).
3. **Global Concatenated ML Displacement Union Bound:** By GF(2)-linearity, d_H(w, Encode(m')) <= d_H(w, Encode(m)) for m' != m holds iff wt(e_trunc & C') >= ceil(wt(C') / 2) >= ceil(d_min / 2) (d_min in {5,952, 10,560, 18,880}). Summing the exact hypergeometric tail over all 2^(8 * k1) - 1 non-zero concatenated codewords bounds candidate-selector miscorrection P_ML_disp <= 2^-256.94 (OHQC-1), 2^-293.12 (OHQC-3), and 2^-485.76 (OHQC-5) — 88 to 222 bits below GMD Forney failure.
4. **Machine-Verified Inner & Full Concatenated Coset Equivariance:** Exhaustively verifies 6,144 / 6,144 inner 256-codeword (rx, margin) equivariance checks (including forced 2-way/multi-way ties yielding margin = 0) and full concatenated Soft-Margin GMD-RS coset equivariance Decode(C(m) ⊕ e') = m ⊕ Decode(e') across OHQC-1, OHQC-3, and OHQC-5 (including beyond-hard-radius rescue at 22 / 24 / 42 symbol errors):

| Profile | Weights | Exact p* | Truncated Var (M1 -> M2) | Model 2 BM-RS | GMD Forney UB | ML Displacement UB | Certified GMD-RS DFR | Ceiling |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **OHQC-1** | (73 / 76, 76) | 0.360323 | 4071.4 -> 3177.8 | 2^-82.29 | 2^-138.52 | 2^-256.94 | **2^-138.52** | < 2^-128 |
| **OHQC-3** | (109 / 116, 116) | 0.379880 | 8442.9 -> 6949.8 | 2^-122.49 | 2^-204.57 | 2^-293.12 | **2^-204.57** | < 2^-192 |
| **OHQC-5** | (141 / 152, 152) | 0.388463 | 13683.4 -> 11512.8 | 2^-161.53 | 2^-263.31 | 2^-485.76 | **2^-263.31** | < 2^-256 |

---

### B. Classical and Quantum Information-Set Decoding (ISD) under Cyclic DOOM

Check `isd_bounds` (`py/isd_doom_bounds.py`, `results/isd_bounds.txt`) evaluates finite-regime classical bit-operation complexity (including M4RI Gaussian elimination, list merges, and physical memory-routing models) and quantum gate complexity for OHQC-M vs FIPS 207 HQC at zero wire-byte overhead:

1. **Sub-Linear Error Weight Collapse and Zero-Window NNS Ceiling:** At rate R = 1/2 and sparse weight W = Theta(sqrt(N)) = o(N), Canto Torres and Sendrier (PQCrypto 2016, Theorem 1) prove that every combinatorial, representation-tree, and nearest-neighbor ISD variant converges to leading exponent -log2(1 - R) = 1; even an idealized zero-cost NNS oracle saves at most 0.45..0.64 bits over 2-level BJMM on OHQC-M.
2. **Asymmetric Tree Splits, Cube-Root 3D Memory Latency Models, and MAGE-Stern:** Allowing odd total weight p = 5 and asymmetric leaves (2, 2; 2, 1) absorbs M = n shifted syndromes onto the weight-1 fourth leaf (147.8 / 218.9 / 282.4 bits under O(1) RAM, 152.7 / 224.0 / 287.6 bits under log M RAM, and 152.2 / 224.1 / 288.2 bits under cube-root M^(1/3) 3D mesh routing), while MAGE-Stern multilevel pivot amortization (Carrier, Hatey, Luzzi, Tillich, ePrint 2026/1498) yields 146.7 / 218.1 / 281.7 Key-Recovery bits.
3. **Bottleneck Equalization vs FIPS 207 HQC:** In FIPS 207 HQC (67 / 76, 101 / 114, 132 / 150), Key Recovery with cyclic DOOM (135.0 / 202.3 / 263.9 MAGE-Stern bits) sits 8.9 to 10.3 bits below Ciphertext Joint (144.3 / 211.2 / 274.2 MAGE-Stern bits). Reinvesting Soft-Margin GMD-RS DFR headroom asymmetrically into (omega / omega_r) under OHQC-M equalizes Key Recovery and Ciphertext Joint while raising minimum KEM hardness by +9.28 / +12.36 / +13.78 classical MAGE-Stern bits and +5.42 / +7.49 / +8.56 four-list KT17 quantum gate bits:

| Profile | Weights | KeyRec BJMM / MAGE | CT-Joint BJMM / MAGE | KT17 Quantum (KR / CT) | KEM Min (MAGE / BJMM / KT17) | Gain vs FIPS 207 HQC (0 B Wire) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **HQC-1 (FIPS 207)** | 67 / 76 | 136.3 / 135.0 | 146.5 / 144.3 | 76.2 / 83.9 | 135.0 / 136.3 / 76.2 | baseline (1.0x) |
| **OHQC-1** | **73 / 76** | **147.8 / 146.7** | **146.5 / 144.3** | **81.6 / 83.9** | **144.3 / 146.5 / 81.6** | **+9.28b MAGE (+10.20b BJMM) / +5.42b q (623x)** |
| **HQC-3 (FIPS 207)** | 101 / 114 | 203.3 / 202.3 | 212.8 / 211.2 | 110.6 / 118.2 | 202.3 / 203.3 / 110.6 | baseline (1.0x) |
| **OHQC-3** | **109 / 116** | **218.9 / 218.1** | **216.2 / 214.7** | **118.1 / 119.8** | **214.7 / 216.2 / 118.1** | **+12.36b MAGE (+12.88b BJMM) / +7.49b q (5,263x)** |
| **HQC-5 (FIPS 207)** | 132 / 150 | 264.8 / 263.9 | 275.9 / 274.2 | 142.2 / 150.7 | 263.9 / 264.8 / 142.2 | baseline (1.0x) |
| **OHQC-5** | **141 / 152** | **282.4 / 281.7** | **279.4 / 277.7** | **150.7 / 152.3** | **277.7 / 279.4 / 150.7** | **+13.78b MAGE (+14.56b BJMM) / +8.56b q (14,048x)** |

---

### C. Origami-512 Bijectivity, 2-Adic Contraction, and SAC Matrices

Check `origami_2adic` (`py/origami_bijection_2adic.py`, `results/origami_2adic.txt`) verifies the algebraic invertibility and differential/avalanche properties of the 16-round 512-bit `OrigamiPermute512` permutation, `OrigamiAONT`, and `OrigamiAcc`:

- **Klimov-Shamir Single-Cycle Condition:** `T_C(x) = (x + ((x * x) | C)) mod 2^w` is bijective iff C is odd (128 / 128 at w = 8) and forms a single cycle of length 2^w iff C mod 8 in {5, 7} (`(C & 5) == 5`, verified exhaustively on 64 / 64 constants at w = 8 and all 128 / 128 OHQC `tstepConst` values at w = 16).
- **2-Adic Hensel Contraction (`TStep64Inv`):** Because a == b (mod 2^t) implies a^2 == b^2 (mod 2^(t+1)) for t >= 1 and ((x^2) | C) == 1 (mod 2) for odd C, iterating x_(t+1) = (y - ((x_t^2) | C)) mod 2^64 from x_0 = 0 satisfies v2(x_t - x) >= t at every step t = 1..64, recovering the unique 64-bit preimage in 64 constant-time steps.
- **2-Adic Valuation Jump (Delta_v2) and Involutions:** Combining `TStep64` with `BitRev64`, lane rotations, and clamped reflections `Fold1D` and `PairHyperplaneCrease` (tau in [2^62, 2^63)) maps high-bit perturbations (v2 = 63 or 62, which are invariant in low bits under pure T-functions) directly into bit 0 or 1 (Delta_v2 = -63 and -62), achieving full 512-bit diffusion (meanHW = 0.500) within 2 to 3 rounds.

---

### D. 320-Bit Division-Free Robert Floyd Sampler and Knuth 0-1 Batcher Proof

Check `sampler_tv` (`py/sampler_tv_bound.py`, `results/sampler_tv.txt`) proves both statistical uniformity and deterministic sorting-network correctness for fixed-weight support sampling and GMD-RS erasure ranking:

1. **Exact Rational Total-Variation Distance (< 2^-296):** For step k (0 <= k < omega) with interval size M_k = n - omega + k + 1 and r_k = 2^320 mod M_k, `multiplyHigh320` / `multiply_high_320` deviates from Uniform({0..M_k - 1}) by exact total-variation distance r_k * (M_k - r_k) / (M_k * 2^320) <= M_k / 2^322. Summing exact rational fractions over k = 0..omega - 1 gives single-vector Delta_TV = 2^-302.30..2^-299.61 (analytic upper bound 2^-296.94 < 2^-296) and joint 3-vector encryption Delta_TV = 2^-298.03 (< 2^-296), providing > 40 bits of statistical margin beyond Category 5 (2^-256) with zero hardware divisions on 64-bit and 32-bit targets.
2. **Exhaustive Knuth 0-1 Principle Proof (N in {46, 56, 73, 76, 90, 109, 116, 141, 152}):** At each outer merge stage p = 1, 2, 4, ... of iterative non-power-of-two Batcher odd-even merge sort, all comparators act strictly inside disjoint wire blocks [2 * p * b .. min(N, 2 * p * (b + 1)) - 1] whose left half (n_L <= p) and right half (n_R <= p) are already sorted by stages < p. Verifying all (n_L + 1) * (n_R + 1) binary vectors 0^a 1^(n_L - a) || 0^b 1^(n_R - b) across every block and stage proves sorting correctness on all 2^N {0, 1}^N inputs (368 comparators / depth 21 at n1 = 46 up to 2,138 comparators / depth 36 at omega_r = 152).

---

### E. C99 Cyclic Ring, Headroom Toom-3, GF(2^8) RS, and Dup-RM Soft-Margin Equivariance

Check `poly_check` (`c/gf2_poly_check.c`, `results/poly_check.txt`) verifies:
- Primality and ord_n(2) = n - 1 for n in {17669, 35851, 57637}.
- 100% bit-for-bit equality between schoolbook GF(2)[X]/(X^n - 1) multiplication, multi-limb Karatsuba (288 / 576 words), and headroom Toom-3 (94->96, 188->192, 302->304 words), plus an unpadded Toom-3 degree-growth negative control.
- Exhaustive GF(2^8) (`0x11B`, alpha = `0x03`) field identities, RS generators g_1, g_3, g_5, and constant-time Berlekamp-Massey + Chien + Forney decoding.
- 100,000 uniform-codeword Dup_m-RM(1, 7) FHT trials per parameter set (300,000 blocks total) confirming 100% coset equivariance of both decoded bytes and Top-2 soft reliability margins (with margin = 0 iff peak multiplicity >= 2).

---

### F. Cross-Tier Go KAT Reproduction, Implicit Rejection, and Canonicality

Check `kat_summary` (`go/main.go`, `results/kat_summary.txt`) executes `ohqc.SelfTest()` and verifies all low-level primitives (`OrigamiPermute512`, `OrigamiDerive`, `OrigamiAONT`, `GF256Mul`, `GF256Inv`), all six canonical OHQC-1/3/5 KAT vectors, non-canonical public-key rejection, and implicit-rejection tamper vectors across every execution tier in `ohqc.AvailableTiers()`.

---

### G. Reduced-Round Differential, Linear, Rotational-XOR, Integral, and Structural Audit of Origami-512

All QROM IND-CCA2 reductions of OHQC and OHQC-OML anchor strictly to SHAKE256 and place zero cryptographic hardness assumptions on Origami-512 (which acts in parallel via XOR inside `OrigamiDerive`, as a SHAKE256-keyed wide-block Feistel transform in `OrigamiAONT`, and as an ephemerally keyed second comparison accumulator in `OrigamiAcc`). Check `origami_reduced_round` (`py/origami_reduced_round.py`, `results/origami_reduced_round.txt`) evaluates whether Origami-512 exhibits any reduced-round differential, linear, rotational, boomerang, integral, or symmetry degeneracy across R = 1..16 rounds:

1. **Reduced-Round 512 x 512 SAC and Structural Ablations (R = 1..6, N = 1,024 per input bit):** Pure `TStep64` + XOR mixing leaves MSB perturbations trapped in 1.0..3.4 of 512 bits (meanHW = 0.0020..0.0066) through R = 6 due to monotonic LSB -> MSB 2-adic propagation (v2(T(x) - T(x')) >= v2(x - x')), and omitting `BitRev64`/reflections (`TStep64` + `laneRot` + ARX) still leaves deterministic unreached cells (max |p - 0.5| = 0.5000) at R = 2. Full Origami-512 activates 100.00% (262,144 / 262,144) of SAC cells by **R = 2** (meanHW = 0.50001, max |p - 0.5| <= 0.0781 at N = 1,024).
2. **Crease-Threshold Differentials and 130,816-Pair BIC (R = 1..5, N = 16,384):** Exact round-0 pre-fold inversion crafts input pairs landing directly astride the reflection thresholds tau_1d[0] - 1 vs tau_1d[0] (`Fold1D`) and a + b = tau_pair[0] - 1 vs tau_pair[0] (`PairHyperplaneCrease`) alongside LSB-0 and MSB-63 flips. All four differential classes reach meanHW = 0.4998..0.5004 (maxBias <= 0.0145) at **R = 2**, and pairwise BIC across all 512 * 511 / 2 = 130,816 output bit pairs drops to mean |Pr[dy_j ⊕ dy_k = 1] - 0.5| = 0.0031 (max <= 0.0195) from **R = 2** onward.
3. **Rotational-XOR, Boomerang Quartets, Cross-Constant C_R, and Lambda-Set Integrals:** Asymmetric NUMS thresholds (`tau1D`, `tauPair`), `BitRev64`, and round constants break Rotational-XOR symmetry (x, rotl64(x, gamma)) for gamma in {1, 8, 16, 32} at **R = 1** (meanHW = 0.4996..0.4999, maxBias <= 0.0152, vs maxBias = 0.5000 at R = 1 and 0.3010..0.4977 at R = 2 on an uncreased Pure-ARX control). Boomerang quartet return (0 / 16,384 exact returns, meanHD = 0.4999, minHD >= 210 / 512), cross-constant forward-backward composition C_R(x) = P2_R^-1(P1_R(x)) between round-constant halves 0..7 and 8..15 (SAC = 0.4999, maxBias <= 0.0132), and higher-order Lambda-set zero-sum integrals of dimensions d in {4, 8, 12} (16, 256, and 4,096 texts across 32 cosets: **0 / 512** balanced bits for both LSB and MSB cubes vs 512 / 512 on Pure-TFunc MSB cubes) all reach uniform sample behavior from **R = 2** onward.
4. **Scaled w = 8 S-Unit Spectrum (2-Bit LSB Affine Caveat) and Exact 16-Round Word-Activity Lower Bounds:** In `TStep64` with `(C & 5) == 5`, output bits 0 (u_0 ⊕ 1) and 1 (u_1 ⊕ u_0 ⊕ C_1) are GF(2)-affine, while `Fold1D(v, tau)` (tau in [2^(w-2), 2^(w-1))) acts identically on MSB v_(w-1) and affinely below v2(tau). Consequently, an **isolated** single-lane S-unit whose `laneRot` places those 2 bits outside the active `Fold1D` borrow bits (such as `laneRot[0] = 0`) exhibits a 1-bit transition with DDT / |LAT| = 256 / 256 (|cor| = 1) at w = 8 (132..232 / 256 when rotated into [v2(tau)..w - 2]), which is subsequently broken across rounds by `PairHyperplaneCrease`, three stages of ADD64 carry chains with odd rotations, and next-round `BitRev64`. Word-level active-component counts are therefore reported strictly as **structural diffusion lower bounds** rather than multiplied by independent per-S-box probabilities. Over the exhaustively verified 1-step ARX word-activity hull (7 / 16 realizable binary tuples, 0 hull gap), exact 255-state Tropical dynamic programming across R = 1..16 proves (with 0 heuristic window gap under both unconstrained adversarial crease-crossing swap != swap' and coherent crease swap == swap'):

| Rounds | R=1 | R=2 | R=3 | R=4 | R=6 | R=8 | R=10 | R=12 | R=14 | R=16 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Diff / Lin Active 64-Bit S-Units (Free & Coh)** | 1 | 2 | 5 | 6 | 10 | 13 | 16 | 20 | 23 | **26** |
| **Diff Active ADD64 Gates (Free & Coh)** | 3 | 7 | 13 | 16 | 26 | 33 | 42 | 52 | 59 | **68** |
| **Lin Dual Active ADD64 Gates (Free / Coh)** | 0 / 0 | 3 / 3 | 6 / 7 | 9 / 10 | 15 / 16 | 21 / 22 | 27 / 28 | 33 / 34 | 39 / 40 | **45 / 46** |
| **Boomerang Quartet S-Units (Strict / R-1 / R-2)** | — | — | — | 8 / 6 / 4 | 16 / 14 / 8 | 24 / 20 / 16 | — | 36 / 34 / 30 | — | **50 / 46 / 44** |

5. **Lane-Permutation Automorphism Group and Constant Independence:** Exhaustive evaluation over all |S_8| = 40,320 lane permutations confirms that the constant-free round has trivial lane-permutation automorphism group (|Aut| = 1, identity only), and all sixteen 512-bit `roundConst` and `tstepConst` round vectors have full GF(2) rank **16 / 16** (`roundConst` pairwise Hamming distance 227..291, mean = 255.80 / 512).

---

## Reproducing

### Dependencies

Go at the version in `go.mod`, Python 3.9 or later with `numpy`, and a C99 compiler (`cc`) with `make`.

### Running

```
python3 analysis/run.py                             # run all 7 checks and verify/write results/*.txt
python3 analysis/run.py list                        # list all checks with expected run times
python3 analysis/run.py all --quick                 # run every check with reduced grids
python3 analysis/run.py all --record                # regenerate analysis/results/*.txt
python3 analysis/run.py <check> [--quick] [--record]
python3 analysis/run.py clean                       # remove temporary build directory if present
```

Run from the module root. Temporary binaries compiled during `poly_check` and `kat_summary` are placed in `analysis/build/` and automatically deleted upon completion so the repository working tree remains clean.

| Directory | Contents |
|---|---|
| `py/` | Certified Soft-Margin GMD-RS & BM-RS Model 2 DFR and coset-equivariance verifier (`dfr_model2.py`), OHQC-M vs FIPS 207 HQC classical/quantum ISD & DOOM bound calculator (`isd_doom_bounds.py`), Origami-512 2-adic & SAC verifier (`origami_bijection_2adic.py`), 320-bit Floyd TV & Knuth 0-1 Batcher verifier (`sampler_tv_bound.py`), and reduced-round Origami-512 SAC/BIC/RX/boomerang/integral & 16-round Tropical DP verifier (`origami_reduced_round.py`) |
| `c/` | Portable C99 GF(2)[X]/(X^n - 1) Karatsuba/Toom-3, GF(2^8), Reed-Solomon, and 100,000-trial Dup_m-RM(1, 7) Top-2 soft-margin equivariance verifier (`gf2_poly_check.c`, `Makefile`) |
| `go/` | Cross-tier Go KAT, tamper implicit-rejection, and canonicality runner (`main.go`) |
| `results/` | Deterministic reference logs (`dfr_model2.txt`, `isd_bounds.txt`, `origami_2adic.txt`, `sampler_tv.txt`, `poly_check.txt`, `kat_summary.txt`, `origami_reduced_round.txt`) |
