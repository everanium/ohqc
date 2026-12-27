#!/usr/bin/env python3
"""Finite-regime classical and quantum Information-Set Decoding (ISD) bounds
for OHQC-M (73/76, 109/116, 141/152) vs FIPS 207 HQC v5.1 (67/76, 101/114, 132/150)
at identical wire sizes across:
  1. Sub-linear weight convergence (Canto Torres & Sendrier, PQCrypto 2016)
     and zero-window nearest-neighbor search (NNS) gain ceiling.
  2. Key Recovery [2n, n] (weight 2*omega, cyclic DOOM M <= n): Prange,
     odd-asymmetric Dumer, symmetric vs asymmetric-leaf 2-level BJMM,
     conservative -log2(n) BJMM-CnD, MAGE-Stern multilevel amortized Gaussian
     elimination (Carrier et al., ePrint 2026/1498), Grover-Prange, and
     Kachigar-Tillich 2017 (KT17) 4-list quantum walk (L2_eff = L2 * M^(1/4)).
  3. Realistic memory-access cost models (O(1), log M, M^(1/3)) and 3-level
     BJMM tree-depth saturation.
  4. Ciphertext Joint [2n + n1*n2, n + 8*k] (weight 3*omega_r, M = 1),
     Ciphertext u-only [2n, n] (weight 2*omega_r, M <= n), and KEM-minimum
     classical/quantum work-factor gains over FIPS 207 HQC v5.1.

Usage:
    python3 analysis/py/isd_doom_bounds.py [--quick]
"""

import math
import sys
import numpy as np

MAX_FACT = 220000
LOG2_FACT = np.zeros(MAX_FACT + 1, dtype=np.float64)
for _i in range(1, MAX_FACT + 1):
    LOG2_FACT[_i] = LOG2_FACT[_i - 1] + math.log2(_i)


def cb(n: int, k: int) -> float:
    if k < 0 or k > n:
        return -math.inf
    return float(LOG2_FACT[n] - LOG2_FACT[k] - LOG2_FACT[n - k])


def cb_vec(n_arr: np.ndarray, k: int) -> np.ndarray:
    if k < 0:
        return np.full_like(n_arr, -np.inf, dtype=np.float64)
    valid = n_arr >= k
    ns = np.where(valid, n_arr, k)
    return np.where(valid, LOG2_FACT[ns] - LOG2_FACT[k] - LOG2_FACT[ns - k], -np.inf)


def lse(*vals: float) -> float:
    m = max(vals)
    if m == -math.inf:
        return -math.inf
    return m + math.log2(sum(2.0 ** (v - m) for v in vals if v > -math.inf))


def lse_arrays(*arrs: np.ndarray) -> np.ndarray:
    stacked = np.stack(arrs, axis=0)
    mx = np.max(stacked, axis=0)
    return mx + np.log2(np.sum(np.exp2(np.maximum(stacked - mx[None, :], -500.0)), axis=0))


def log_ge_m4ri(N: int, r: int) -> float:
    ops = (r * r * (N - 0.5 * r)) / math.log2(r)
    return math.log2(ops)


def log_ge_mage_amortized(N: int, r: int, k_reuse_cols: int = 256) -> float:
    """Amortized per-leaf pivot update cost in MAGE-Stern (Carrier, Hatey,
    Luzzi, Tillich, ePrint 2026/1498): reusing r - s pivots across 2^s sibling
    leaves reduces per-instance Gaussian elimination from full M4RI to
    incremental row operations.
    """
    s = min(r // 8, 32)
    amort_ops = max(float(r * k_reuse_cols), (s * r * (N - 0.5 * r)) / 64.0)
    return math.log2(amort_ops)


def mem_penalty_vec(log_mem_bits: np.ndarray, model: str) -> np.ndarray:
    if model == "const":
        return np.zeros_like(log_mem_bits)
    if model == "log":
        return np.where(log_mem_bits > 0.0, np.log2(np.maximum(2.0, log_mem_bits)), 0.0)
    if model == "cbrt":
        return np.maximum(0.0, (log_mem_bits - 21.0) / 3.0)
    raise ValueError(f"unknown memory model {model!r}")


def doom_candidates(m_max: int, quick: bool) -> list[int]:
    if m_max <= 1:
        return [1]
    if quick:
        cands = sorted({1, 16, 128, 1024, 4096, max(1, m_max // 4), max(1, m_max // 2), m_max})
        return [c for c in cands if c <= m_max]
    out = [1]
    c = 2
    while c < m_max:
        out.append(c)
        c <<= 1
    if out[-1] != m_max:
        out.append(m_max)
    return out


def eval_prange(N: int, K: int, W: int, m_max: int) -> tuple[float, float]:
    r = N - K
    lge = log_ge_m4ri(N, r)
    log_p = cb(r, W) - cb(N, W)
    no_d = max(0.0, -log_p) + lge
    ex_d = max(0.0, -log_p - math.log2(m_max)) + lge
    return no_d, ex_d


def eval_dumer_asymmetric(
    N: int,
    K: int,
    W: int,
    m_max: int,
    quick: bool,
    ge_override: float | None = None,
    mem_model: str = "const",
) -> tuple[tuple[float, str, float], tuple[float, str, float]]:
    r = N - K
    lge = ge_override if ge_override is not None else log_ge_m4ri(N, r)
    m_list = doom_candidates(m_max, quick)
    p_hi = 6 if quick else 8

    best_no = (math.inf, "", 0.0)
    best_ex = (math.inf, "", 0.0)

    l_hi_max = min(r, 96)
    ls_all = np.arange(1, l_hi_max + 1, dtype=np.int64)

    for p1 in range(0, p_hi + 1):
        for p2 in range(0, p_hi + 1):
            ps = p1 + p2
            if ps == 0 or ps > W:
                continue
            wrem = W - ps
            l_hi = min(r - wrem, 96)
            if l_hi < 1:
                continue
            ls = ls_all[:l_hi]
            kl = K + ls
            k1 = kl // 2
            k2 = kl - k1
            valid = (p1 <= k1) & (p2 <= k2)
            if not np.any(valid):
                continue
            ls = ls[valid]
            k1 = k1[valid]
            k2 = k2[valid]
            cb_k1 = cb_vec(k1, p1)
            cb_k2 = cb_vec(k2, p2)
            bscale = np.log2(np.maximum(2.0, ls.astype(np.float64)))
            log_p = cb_k1 + cb_k2 + cb_vec(r - ls, wrem) - cb(N, W)
            coll_off = math.log2(max(2, 2 * max(1, wrem)))
            lge_arr = np.full_like(cb_k1, lge)

            for m_use in m_list:
                lm = math.log2(m_use)
                lL1 = cb_k1
                lL2 = cb_k2 + lm
                l_mem = np.minimum(lL1, lL2) + bscale
                mp = mem_penalty_vec(l_mem, mem_model)
                l_iter = np.maximum(0.0, -log_p - lm)
                l_coll = np.maximum(0.0, lL1 + lL2 - ls) + coll_off
                tots = l_iter + lse_arrays(lge_arr, lL1 + bscale + mp, lL2 + bscale + mp, l_coll + mp)
                idx = int(np.argmin(tots))
                tot = float(tots[idx])
                if m_use == 1 and tot < best_no[0]:
                    best_no = (tot, f"p=({p1},{p2}),l={int(ls[idx])},M={m_use}", float(l_mem[idx]))
                if tot < best_ex[0]:
                    best_ex = (tot, f"p=({p1},{p2}),l={int(ls[idx])},M={m_use}", float(l_mem[idx]))
    return best_no, best_ex


def eval_bjmm_2l(
    N: int,
    K: int,
    W: int,
    m_max: int,
    quick: bool,
    allow_asymmetric: bool = True,
    ge_override: float | None = None,
    mem_model: str = "const",
    ideal_zero_overhead_nns: bool = False,
) -> tuple[tuple[float, str, float], tuple[float, str, float]]:
    """2-level representation-tree BJMM / May-Meurer.
    When allow_asymmetric=True, allows odd total p = p1A + p1B and asymmetric
    leaf weights (p2a, p2b) vs (p2c, p2d) so the 4th leaf absorbing M_use
    shifted syndromes can take smaller weight, preventing symmetric-tree list
    imbalance under cyclic DOOM.
    """
    r = N - K
    lge = ge_override if ge_override is not None else log_ge_m4ri(N, r)
    m_list = doom_candidates(m_max, quick)

    best_no = (math.inf, "", 0.0)
    best_ex = (math.inf, "", 0.0)

    p_range = range(2, 10 if quick else 12) if allow_asymmetric else range(2, 12, 2)
    r1_step = 2
    l_step = 2 if quick else 1
    eps_choices = (0, 1) if quick else (0, 1, 2)

    for p in p_range:
        if p > W:
            continue
        wrem = W - p
        for eps1 in eps_choices:
            if not allow_asymmetric:
                if p % 2 != 0:
                    continue
                p1_pairs = [(p // 2 + eps1, p // 2 + eps1)]
            else:
                p_half_lo = p // 2
                p_half_hi = p - p_half_lo
                p1_pairs = [(p_half_hi + eps1, p_half_lo + eps1)]
                if p_half_hi != p_half_lo:
                    p1_pairs.append((p_half_lo + eps1, p_half_hi + eps1))

            for p1A, p1B in p1_pairs:
                p2a = (p1A + 1) // 2 if allow_asymmetric else (p1A // 2)
                p2b = p1A - p2a
                if allow_asymmetric:
                    leaf_B_choices = [
                        (p1B - d_cand, d_cand)
                        for d_cand in range(max(0, p1B // 2 - 1), p1B // 2 + 1)
                    ]
                else:
                    leaf_B_choices = [(p1A // 2, p1A - p1A // 2)]

                for p2c, p2d in leaf_B_choices:
                    p_core = p1A - eps1
                    if p_core < 0 or p_core > p:
                        continue
                    l_end = min(r - wrem, 108)
                    if l_end < 1:
                        continue
                    ls_full = np.arange(1, l_end + 1, l_step, dtype=np.int64)
                    kl_f = K + ls_full
                    k1_f = kl_f // 2
                    k2_f = kl_f - k1_f
                    valid = (p <= kl_f) & (p2a <= k1_f) & (p2b <= k2_f) & (p2c <= k1_f) & (p2d <= k2_f)
                    if not np.any(valid):
                        continue
                    ls_v = ls_full[valid]
                    kl_v = kl_f[valid]
                    k1_v = k1_f[valid]
                    k2_v = k2_f[valid]

                    b2a_v = cb_vec(k1_v, p2a)
                    b2b_v = cb_vec(k2_v, p2b)
                    b2c_v = cb_vec(k1_v, p2c)
                    b2d_base_v = cb_vec(k2_v, p2d)
                    log_rep_v = cb(p, p_core) + cb_vec(kl_v - p, eps1)
                    psA_v = b2a_v + b2b_v - cb_vec(kl_v, p1A)
                    psB_v = b2c_v + b2d_base_v - cb_vec(kl_v, p1B)
                    log_eff_rep_v = np.maximum(0.0, log_rep_v + psA_v + psB_v)

                    if ideal_zero_overhead_nns:
                        log_p_v = np.full_like(b2a_v, cb(K, min(K, p)) + cb(r, wrem) - cb(N, W))
                    else:
                        log_p_v = cb_vec(kl_v, p) + cb_vec(r - ls_v, wrem) - cb(N, W)

                    coll_off = math.log2(max(2, 2 * max(1, wrem)))
                    r1_hi = 32 if eps1 > 0 else 16

                    for r1 in range(0, r1_hi + 1, r1_step):
                        rmask = ls_v >= max(1, r1)
                        if not np.any(rmask):
                            continue
                        ls = ls_v[rmask]
                        b2a = b2a_v[rmask]
                        b2b = b2b_v[rmask]
                        b2c = b2c_v[rmask]
                        b2d_base = b2d_base_v[rmask]
                        rep_def = np.maximum(0.0, r1 - log_eff_rep_v[rmask])
                        log_p = log_p_v[rmask]
                        l1A = np.maximum(0.0, b2a + b2b - r1)
                        r1_scale = math.log2(max(2, r1 + 1))
                        l0_scale = np.log2(np.maximum(2.0, (ls - r1 + 1).astype(np.float64)))
                        lge_arr = np.full_like(b2a, lge)
                        mem_ab = np.minimum(b2a, b2b) + r1_scale

                        for m_use in m_list:
                            lm = math.log2(m_use)
                            b2d = b2d_base + lm
                            l1B = np.maximum(0.0, b2c + b2d - r1)
                            l0_coll = np.maximum(0.0, l1A + l1B - (ls - r1))
                            l_mem = np.maximum(
                                np.maximum(mem_ab, np.minimum(b2c, b2d) + r1_scale),
                                np.minimum(l1A, l1B) + l0_scale,
                            )
                            mp = mem_penalty_vec(l_mem, mem_model)
                            l_iter = np.maximum(0.0, -log_p - lm + rep_def)
                            c_ops = lse_arrays(
                                lge_arr,
                                lse_arrays(b2a, b2b, b2c, b2d) + r1_scale + mp,
                                lse_arrays(l1A, l1B) + l0_scale + mp,
                                l0_coll + coll_off + mp,
                            )
                            tots = l_iter + c_ops
                            idx = int(np.argmin(tots))
                            tot = float(tots[idx])
                            if m_use == 1 and tot < best_no[0]:
                                best_no = (
                                    tot,
                                    f"p={p}({p2a},{p2b};{p2c},{p2d}),e1={eps1},r1={r1},l={int(ls[idx])},M={m_use}",
                                    float(l_mem[idx]),
                                )
                            if tot < best_ex[0]:
                                best_ex = (
                                    tot,
                                    f"p={p}({p2a},{p2b};{p2c},{p2d}),e1={eps1},r1={r1},l={int(ls[idx])},M={m_use}",
                                    float(l_mem[idx]),
                                )
    return best_no, best_ex


def eval_bjmm_3l(
    N: int, K: int, W: int, m_max: int, mem_model: str = "const"
) -> tuple[float, str, float]:
    r = N - K
    lge = log_ge_m4ri(N, r)
    m_list = [1, max(1, m_max // 4), m_max] if m_max > 1 else [1]
    best = (math.inf, "", 0.0)

    for p in range(5, 12):
        if p > W:
            continue
        wrem = W - p
        for eps1 in (0, 1):
            p1A = (p + 1) // 2 + eps1
            p1B = (p // 2) + eps1
            for eps2 in (0, 1):
                p2A = (p1A + 1) // 2 + eps2
                p2B = (p1A // 2) + eps2
                p2C = (p1B + 1) // 2 + eps2
                p2D = (p1B // 2) + eps2
                l3_base = [
                    ((p2A + 1) // 2, p2A // 2),
                    ((p2B + 1) // 2, p2B // 2),
                    ((p2C + 1) // 2, p2C // 2),
                ]
                for d8 in range(max(0, p2D // 2 - 1), p2D // 2 + 1):
                    c7 = p2D - d8
                    l_hi = min(r - wrem, 100)
                    for r2 in range(0, 25, 4):
                        for r1 in range(r2, 41, 4):
                            ls = np.arange(max(1, r1), l_hi, 3, dtype=np.int64)
                            if len(ls) == 0:
                                continue
                            kl = K + ls
                            k1 = kl // 2
                            k2 = kl - k1
                            lv0 = cb_vec(k1, l3_base[0][0])
                            lv1 = cb_vec(k2, l3_base[0][1])
                            lv2 = cb_vec(k1, l3_base[1][0])
                            lv3 = cb_vec(k2, l3_base[1][1])
                            lv4 = cb_vec(k1, l3_base[2][0])
                            lv5 = cb_vec(k2, l3_base[2][1])
                            lv6 = cb_vec(k1, c7)
                            lv7_b = cb_vec(k2, d8)
                            valid = (
                                (lv0 > -np.inf) & (lv1 > -np.inf) & (lv2 > -np.inf) & (lv3 > -np.inf)
                                & (lv4 > -np.inf) & (lv5 > -np.inf) & (lv6 > -np.inf) & (lv7_b > -np.inf)
                                & (kl >= max(p, p1A, p1B))
                            )
                            if not np.any(valid):
                                continue
                            ls = ls[valid]
                            kl = kl[valid]
                            lv0, lv1, lv2, lv3 = lv0[valid], lv1[valid], lv2[valid], lv3[valid]
                            lv4, lv5, lv6, lv7_b = lv4[valid], lv5[valid], lv6[valid], lv7_b[valid]

                            rep2_A = cb(p1A, p1A // 2) + cb_vec(kl - p1A, eps2) + 2.0 * (lv0 + lv1 - cb_vec(kl, p2A))
                            rep2_B = (
                                cb(p1B, p1B // 2) + cb_vec(kl - p1B, eps2)
                                + (lv4 + lv5 - cb_vec(kl, p2C))
                                + (lv6 + lv7_b - cb_vec(kl, p2D))
                            )
                            def2_A = np.maximum(0.0, r2 - np.maximum(0.0, rep2_A))
                            def2_B = np.maximum(0.0, r2 - np.maximum(0.0, rep2_B))
                            rep1 = cb(p, p // 2) + cb_vec(kl - p, eps1) - def2_A - def2_B
                            def_tot = np.maximum(0.0, r1 - np.maximum(0.0, rep1))

                            L2_0 = np.maximum(0.0, lv0 + lv1 - r2)
                            L2_1 = np.maximum(0.0, lv2 + lv3 - r2)
                            L2_2 = np.maximum(0.0, lv4 + lv5 - r2)
                            L1_A = np.maximum(0.0, L2_0 + L2_1 - (r1 - r2))
                            log_p = cb_vec(kl, p) + cb_vec(r - ls, wrem) - cb(N, W)
                            coll_off = math.log2(max(2, 2 * max(1, wrem)))
                            lge_arr = np.full_like(lv0, lge)

                            for m_use in m_list:
                                lm = math.log2(m_use)
                                lv7 = lv7_b + lm
                                L2_3 = np.maximum(0.0, lv6 + lv7 - r2)
                                L1_B = np.maximum(0.0, L2_2 + L2_3 - (r1 - r2))
                                L0_c = np.maximum(0.0, L1_A + L1_B - (ls - r1))
                                l_mem = np.maximum(
                                    np.maximum(
                                        np.maximum(np.minimum(lv0, lv1), np.minimum(lv6, lv7)) + 4.0,
                                        np.maximum(np.minimum(L2_0, L2_1), np.minimum(L2_2, L2_3)) + 5.0,
                                    ),
                                    np.minimum(L1_A, L1_B) + 6.0,
                                )
                                mp = mem_penalty_vec(l_mem, mem_model)
                                l_iter = np.maximum(0.0, -log_p - lm + def_tot)
                                c_ops = lse_arrays(
                                    lge_arr,
                                    lse_arrays(lv0, lv1, lv2, lv3, lv4, lv5, lv6, lv7) + 4.0 + mp,
                                    lse_arrays(L2_0, L2_1, L2_2, L2_3) + 5.0 + mp,
                                    lse_arrays(L1_A, L1_B) + 6.0 + mp,
                                    L0_c + coll_off + mp,
                                )
                                tots = l_iter + c_ops
                                idx = int(np.argmin(tots))
                                tot = float(tots[idx])
                                if tot < best[0]:
                                    best = (
                                        tot,
                                        f"p={p},e=({eps1},{eps2}),r=({r2},{r1},{int(ls[idx])}),M={m_use}",
                                        float(l_mem[idx]),
                                    )
    return best


def eval_grover_prange(N: int, K: int, W: int, m_max: int) -> tuple[float, float]:
    r = N - K
    lge = log_ge_m4ri(N, r)
    log_p = cb(r, W) - cb(N, W)
    no_d = 0.5 * max(0.0, -log_p) + lge
    ex_d = 0.5 * max(0.0, -log_p - math.log2(m_max)) + lge
    return no_d, ex_d


def eval_kt17_quantum(
    N: int, K: int, W: int, m_max: int, quick: bool
) -> tuple[tuple[float, str], tuple[float, str], tuple[float, str]]:
    """Evaluates Kachigar-Tillich 2017 (KT17) 4-list MNRS quantum walk ISD:
      1. Single-target (M = 1, No DOOM)
      2. Sound DOOM (M in {1..m_max} loaded into 4th base list -> L2_eff = L2 * M^(1/4))
      3. Unbalanced free-lunch control (subtracting 0.5*log2(m_max) from outer loop
         while keeping L2 at M = 1).
    """
    r = N - K
    lge = log_ge_m4ri(N, r)
    m_list = doom_candidates(m_max, quick)

    best_no = (math.inf, "")
    best_doom = (math.inf, "")
    best_omitted_m = (math.inf, "")

    r1_step = 2 if quick else 1

    for p in range(4, 22, 2):
        if p > W:
            continue
        wrem = W - p
        for eps1 in (0, 1, 2):
            p1 = p // 2 + eps1
            p2a = p1 // 2
            p2b = p1 - p2a
            l_max_kt = min(r - wrem, 90)
            if l_max_kt < 1:
                continue
            ls_kt = np.arange(1, l_max_kt + 1, dtype=np.int64)
            kl_kt = K + ls_kt
            k1_kt = kl_kt // 2
            k2_kt = kl_kt - k1_kt
            v_kt = (p <= kl_kt) & (p1 <= kl_kt) & (p2a <= k1_kt) & (p2b <= k2_kt)
            if not np.any(v_kt):
                continue
            ls_kt = ls_kt[v_kt]
            kl_kt = kl_kt[v_kt]
            k1_kt = k1_kt[v_kt]
            k2_kt = k2_kt[v_kt]
            cb_a = cb_vec(k1_kt, p2a)
            cb_b = cb_vec(k2_kt, p2b)
            log_r1_v = cb(p, p // 2) + cb_vec(kl_kt - p, eps1)
            ps1_v = cb_a + cb_b - cb_vec(kl_kt, p1)
            log_r1_eff_v = np.maximum(0.0, log_r1_v + 2.0 * ps1_v)
            log_l2_base_v = 0.5 * (cb_a + cb_b)
            log_p_v = cb_vec(kl_kt, p) + cb_vec(r - ls_kt, wrem) - cb(N, W)
            b_poly_v = np.log2(np.maximum(2.0, ls_kt.astype(np.float64)))

            for r1 in range(0, 22, r1_step):
                for rw in range(6, 40):
                    l_lo = max(r1 + 1, 2 * rw - r1 - 6)
                    l_hi = min(r - wrem, 2 * rw + 10)
                    mask = (ls_kt >= l_lo) & (ls_kt <= l_hi) & (((ls_kt - l_lo) & 1) == 0)
                    if not np.any(mask):
                        continue
                    ls = ls_kt[mask]
                    log_r1_eff = log_r1_eff_v[mask]
                    log_l2_base = log_l2_base_v[mask]
                    log_p = log_p_v[mask]
                    b_poly = b_poly_v[mask]
                    setup = max(float(rw), 2.0 * rw - r1)
                    setup_arr = np.full_like(log_p, setup)
                    upd1 = np.full_like(log_p, max(0.0, float(rw - r1)))
                    upd2 = np.maximum(0.0, (3 * rw - r1 - ls).astype(np.float64))
                    update = lse_arrays(upd1, upd2)
                    lge_arr = np.full_like(log_p, lge)

                    for m_use in m_list:
                        lm = math.log2(m_use)
                        log_l2_eff = log_l2_base + 0.25 * lm
                        ok_m = rw <= log_l2_eff
                        if not np.any(ok_m):
                            continue
                        log_outer = 0.5 * np.maximum(0.0, -log_p[ok_m] - lm)
                        log_eps = np.minimum(0.0, log_r1_eff[ok_m] + 4.0 * (rw - log_l2_eff[ok_m]))
                        walk = -0.5 * log_eps + 0.5 * rw + update[ok_m]
                        l_in = lse_arrays(setup_arr[ok_m], walk) + b_poly[ok_m]
                        tots = log_outer + lse_arrays(lge_arr[ok_m], l_in)
                        idx = int(np.argmin(tots))
                        tot = float(tots[idx])
                        l_win = int(ls[ok_m][idx])
                        desc = f"p={p},e1={eps1},r1={r1},rw={rw},l={l_win},M={m_use}"
                        if m_use == 1 and tot < best_no[0]:
                            best_no = (tot, desc)
                        if tot < best_doom[0]:
                            best_doom = (tot, desc)

                    if m_max > 1:
                        ok_c = rw <= log_l2_base
                        if np.any(ok_c):
                            lm_full = math.log2(m_max)
                            log_outer_ctrl = 0.5 * np.maximum(0.0, -log_p[ok_c] - lm_full)
                            log_eps_ctrl = np.minimum(0.0, log_r1_eff[ok_c] + 4.0 * (rw - log_l2_base[ok_c]))
                            walk_ctrl = -0.5 * log_eps_ctrl + 0.5 * rw + update[ok_c]
                            l_in_ctrl = lse_arrays(setup_arr[ok_c], walk_ctrl) + b_poly[ok_c]
                            tots_ctrl = log_outer_ctrl + lse_arrays(lge_arr[ok_c], l_in_ctrl)
                            idx_c = int(np.argmin(tots_ctrl))
                            tot_ctrl = float(tots_ctrl[idx_c])
                            if tot_ctrl < best_omitted_m[0]:
                                best_omitted_m = (tot_ctrl, f"p={p},e1={eps1},r1={r1},rw={rw},l={int(ls[ok_c][idx_c])}")

    return best_no, best_doom, best_omitted_m


def main() -> None:
    quick = "--quick" in sys.argv[1:] or "quick" in sys.argv[1:]

    print("=== 1. Sub-Linear Error Weight Convergence (Canto Torres & Sendrier, PQCrypto 2016) ===")
    print("  N = 2n       W     W/N        Prange / W   Dumer / W    BJMM-2L / W   Zero-Window NNS Ceiling")
    print("  ----------   ----  ---------  ----------   ----------   -----------   -----------------------")
    for n_asy in (4096, 17669, 35851, 57637, 100000):
        N_a, K_a = 2 * n_asy, n_asy
        W_a = int(round(math.sqrt(N_a)))
        pr_a, _ = eval_prange(N_a, K_a, W_a, 1)
        du_a, _ = eval_dumer_asymmetric(N_a, K_a, W_a, 1, quick=True)
        bj_a, _ = eval_bjmm_2l(N_a, K_a, W_a, 1, quick=True)
        bj_nns, _ = eval_bjmm_2l(N_a, K_a, W_a, 1, quick=True, ideal_zero_overhead_nns=True)
        nns_cap = bj_a[0] - bj_nns[0]
        print(
            f"  {N_a:10d}   {W_a:4d}  {W_a / N_a:9.6f}    {pr_a / W_a:8.4f}     "
            f"{du_a[0] / W_a:8.4f}      {bj_a[0] / W_a:8.4f}       <= {nns_cap:5.2f}b (0-cost NNS)"
        )

    suites = [
        ("HQC-1 v5.1", False, 128, 17669, 67, 76, 46 * 384, 16 * 8),
        ("OHQC-1",     True,  128, 17669, 73, 76, 46 * 384, 16 * 8),
        ("HQC-3 v5.1", False, 192, 35851, 101, 114, 56 * 640, 24 * 8),
        ("OHQC-3",     True,  192, 35851, 109, 116, 56 * 640, 24 * 8),
        ("HQC-5 v5.1", False, 256, 57637, 132, 150, 90 * 640, 32 * 8),
        ("OHQC-5",     True,  256, 57637, 141, 152, 90 * 640, 32 * 8),
    ]

    print("\n=== 2. Key Recovery ISD Bounds: [N = 2n, K = n, W = 2*omega], Cyclic DOOM M <= n (OHQC-M vs FIPS 207 v5.1) ===")
    print("Scheme      Cat  2*w  Prange(NoD/ExD)  Dumer-Asym(NoD/ExD)  BJMM-Asym(NoD/ExD)  BJMM-CnD  MAGE-ExD  GroverPr(ExD)  KT17-QWalk(NoD/ExD)")
    print("----------  ---  ---  ---------------  -------------------  ------------------  --------  --------  -------------  -------------------")

    kr_cache = {}
    for label, is_ohqc, cat, n, w, wr, n1n2, k_bits in suites:
        N, K, W = 2 * n, n, 2 * w
        r = N - K
        pr_no, pr_ex = eval_prange(N, K, W, n)
        dum_no, dum_ex = eval_dumer_asymmetric(N, K, W, n, quick)
        bj_sym_no, bj_sym_ex = eval_bjmm_2l(N, K, W, n, quick, allow_asymmetric=False)
        bj_no, bj_ex = eval_bjmm_2l(N, K, W, n, quick, allow_asymmetric=True)
        cnd_kr = bj_sym_no[0] - math.log2(n)

        lge_mage = log_ge_mage_amortized(N, r)
        _, mage_dum = eval_dumer_asymmetric(N, K, W, n, quick, ge_override=lge_mage)
        _, mage_bj = eval_bjmm_2l(N, K, W, n, quick, ge_override=lge_mage)
        mage_best = min(mage_dum[0], mage_bj[0])

        _, gp_ex = eval_grover_prange(N, K, W, n)
        kt_no, kt_ex, kt_ctrl = eval_kt17_quantum(N, K, W, n, quick)

        if is_ohqc:
            assert dum_ex[0] >= cat + 15.0 and bj_ex[0] >= cat + 15.0
            assert cnd_kr >= cat + 10.0 and mage_best >= cat + 14.0
            assert kt_ex[0] >= cat // 2 + 16.0

        print(
            f"{label:10s}  {cat:3d}  {W:3d}  {pr_no:5.1f} / {pr_ex:5.1f}    {dum_no[0]:5.1f} / {dum_ex[0]:5.1f}      "
            f"{bj_no[0]:5.1f} / {bj_ex[0]:5.1f}       {cnd_kr:6.1f}    {mage_best:6.1f}      {gp_ex:6.1f}      "
            f"{kt_no[0]:5.1f} / {kt_ex[0]:5.1f}"
        )
        kr_cache[label] = (dum_ex, bj_sym_ex, bj_ex, cnd_kr, mage_best, kt_ex, kt_ctrl)

    print("\n--- Key Recovery Structural Notes (OHQC-M Asymmetric DOOM, MAGE-Stern, and 4th-List Quantum Walk) ---")
    for label, is_ohqc, cat, n, w, wr, n1n2, k_bits in suites:
        if not is_ohqc:
            continue
        dum_ex, bj_sym_ex, bj_ex, cnd_kr, mage_best, kt_ex, kt_ctrl = kr_cache[label]
        q_diff = kt_ex[0] - kt_ctrl[0]
        print(
            f"  {label}: Dumer ExD [{dum_ex[1]}] = {dum_ex[0]:.2f}b | "
            f"BJMM-Asym ExD [{bj_ex[1]}] = {bj_ex[0]:.2f}b (sym {bj_sym_ex[0]:.2f}b, CnD {cnd_kr:.2f}b) | "
            f"MAGE-Stern = {mage_best:.2f}b | "
            f"KT17 4th-list M_use = {kt_ex[0]:.2f}b (omitting M^(1/4) gives {kt_ctrl[0]:.2f}b, +{q_diff:.2f}b)"
        )

    print("\n=== 3. Realistic Memory-Access Cost Models & 3-Level BJMM Saturation (Key Recovery, DOOM M <= n) ===")
    print("Scheme      2L-BJMM(O(1)) [Mem]   3L-BJMM(O(1)) [Mem]   Oracle-NNS-LB   2L-BJMM(log M)   2L-BJMM(M^1/3)   3L-BJMM(M^1/3)")
    print("----------  -------------------   -------------------   -------------   --------------   --------------   --------------")
    for label, is_ohqc, cat, n, w, wr, n1n2, k_bits in suites:
        N_v, K_v, W_v = 2 * n, n, 2 * w
        _, bj2_c = eval_bjmm_2l(N_v, K_v, W_v, n, quick=True, mem_model="const")
        bj3_c = eval_bjmm_3l(N_v, K_v, W_v, n, mem_model="const")
        _, bj2_nns = eval_bjmm_2l(N_v, K_v, W_v, n, quick=True, ideal_zero_overhead_nns=True)
        _, bj2_log = eval_bjmm_2l(N_v, K_v, W_v, n, quick=True, mem_model="log")
        _, bj2_cb = eval_bjmm_2l(N_v, K_v, W_v, n, quick=True, mem_model="cbrt")
        bj3_cb = eval_bjmm_3l(N_v, K_v, W_v, n, mem_model="cbrt")
        print(
            f"{label:10s}  {bj2_c[0]:6.2f}b [2^{bj2_c[2]:4.1f}]      {bj3_c[0]:6.2f}b [2^{bj3_c[2]:4.1f}]        "
            f"{bj2_nns[0]:6.2f}b        {bj2_log[0]:6.2f}b          {bj2_cb[0]:6.2f}b           {bj3_cb[0]:6.2f}b"
        )

    print("\n=== 4. Ciphertext Joint / u-Only ISD Bounds & Complete KEM-Minimum Gain vs FIPS 207 v5.1 ===")
    print("Scheme      3*wr  CT-Joint(BJMM/MAGE/KT17)  CT-uOnly(BJMM/MAGE/KT17)  KEM-Min(MAGE/BJMM/KT17)  Gain vs FIPS 207 v5.1 (0 B wire)")
    print("----------  ----  ------------------------  ------------------------  -----------------------  --------------------------------")

    kem_baselines = {}
    for label, is_ohqc, cat, n, w, wr, n1n2, k_bits in suites:
        N_ct, K_ct, W_ct = 2 * n + n1n2, n + k_bits, 3 * wr
        bj_ct, _ = eval_bjmm_2l(N_ct, K_ct, W_ct, 1, quick)
        mage_ct, _ = eval_bjmm_2l(N_ct, K_ct, W_ct, 1, quick, ge_override=log_ge_mage_amortized(N_ct, N_ct - K_ct))
        kt_ct, _, _ = eval_kt17_quantum(N_ct, K_ct, W_ct, 1, quick)

        N_u, K_u, W_u = 2 * n, n, 2 * wr
        _, bj_u = eval_bjmm_2l(N_u, K_u, W_u, n, quick)
        lge_u = log_ge_mage_amortized(N_u, N_u - K_u)
        _, md_u = eval_dumer_asymmetric(N_u, K_u, W_u, n, quick, ge_override=lge_u)
        _, mb_u = eval_bjmm_2l(N_u, K_u, W_u, n, quick, ge_override=lge_u)
        mage_u = min(md_u[0], mb_u[0])
        _, kt_u, _ = eval_kt17_quantum(N_u, K_u, W_u, n, quick)

        _, _, bj_kr, _, mage_kr, kt_kr, _ = kr_cache[label]
        kem_mage = min(mage_kr, mage_ct[0], mage_u)
        kem_bjmm = min(bj_kr[0], bj_ct[0], bj_u[0])
        kem_kt17 = min(kt_kr[0], kt_ct[0], kt_u[0])

        if not is_ohqc:
            kem_baselines[cat] = (kem_mage, kem_bjmm, kem_kt17)
            gain_str = "baseline (1.0x)"
        else:
            b_mage, b_bjmm, b_kt17 = kem_baselines[cat]
            d_mage = kem_mage - b_mage
            d_bjmm = kem_bjmm - b_bjmm
            d_kt17 = kem_kt17 - b_kt17
            assert d_mage >= 8.5 and d_bjmm >= 9.0 and d_kt17 >= 4.0
            gain_str = f"{d_mage:+5.2f}b MAGE ({d_bjmm:+5.2f}b BJMM) / {d_kt17:+4.2f}b q ({2.0 ** d_mage:,.0f}x)"

        print(
            f"{label:10s}  {W_ct:4d}   {bj_ct[0]:5.1f} / {mage_ct[0]:5.1f} / {kt_ct[0]:5.1f}     "
            f"{bj_u[0]:5.1f} / {mage_u:5.1f} / {kt_u[0]:5.1f}     "
            f"{kem_mage:5.1f} / {kem_bjmm:5.1f} / {kem_kt17:5.1f}    {gain_str}"
        )

    print("\nALL CLASSICAL AND QUANTUM ISD SECURITY BOUNDS VERIFIED.")


if __name__ == "__main__":
    main()
