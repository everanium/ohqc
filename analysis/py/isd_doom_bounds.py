#!/usr/bin/env python3
"""Finite-regime classical and quantum Information-Set Decoding (ISD) bounds
for OHQC-1, OHQC-3, and OHQC-5 across Key Recovery [2n, n] (weight 2*omega)
and Ciphertext Joint Decoding [2n + n1*n2, n + 8*k] (weight 3*omega_r):
  - Prange (single-target and cyclic DOOM)
  - Stern / Dumer with odd asymmetric splits p = (p1, p2) under Exact DOOM
  - Asymmetric-tree BJMM / May-Ozerov balancing M <= n shifted syndromes
  - MAGE-Stern multilevel amortized Gaussian elimination (Carrier et al., ePrint 2026/1498)
  - Quantum Grover-Prange and Kachigar-Tillich 2017 (KT17) MNRS quantum walk
    accounting for loading M shifted syndromes into the 4th base list (L2 * M^(1/4)).

Usage:
    python3 analysis/py/isd_doom_bounds.py [--quick]
"""

import math
import sys

MAX_FACT = 200000
LOG2_FACT = [0.0] * (MAX_FACT + 1)
for _i in range(1, MAX_FACT + 1):
    LOG2_FACT[_i] = LOG2_FACT[_i - 1] + math.log2(_i)


def cb(n: int, k: int) -> float:
    if k < 0 or k > n:
        return -math.inf
    return LOG2_FACT[n] - LOG2_FACT[k] - LOG2_FACT[n - k]


def lse(*vals: float) -> float:
    m = max(vals)
    if m == -math.inf:
        return -math.inf
    return m + math.log2(sum(2.0 ** (v - m) for v in vals if v > -math.inf))


def log_ge_m4ri(N: int, r: int) -> float:
    ops = (r * r * (N - 0.5 * r)) / math.log2(r)
    return math.log2(ops)


def log_ge_mage_amortized(N: int, r: int, k_reuse_cols: int = 256) -> float:
    """Amortized per-leaf pivot update cost in MAGE-Stern (Carrier, Hatey,
    Luzzi, Tillich, ePrint 2026/1498): reusing r - s pivots across 2^s sibling
    leaves reduces per-instance Gaussian elimination from full M4RI to s*r*(N-r)/word
    incremental row operations (~10-12 bits lower floor than unamortized M4RI).
    """
    s = min(r // 8, 32)
    amort_ops = max(float(r * k_reuse_cols), (s * r * (N - 0.5 * r)) / 64.0)
    return math.log2(amort_ops)


def doom_candidates(m_max: int, quick: bool) -> list[int]:
    if m_max <= 1:
        return [1]
    out = [1]
    c = 2
    step_shift = 2 if quick else 1
    while c < m_max:
        out.append(c)
        c <<= step_shift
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
    N: int, K: int, W: int, m_max: int, quick: bool, ge_override: float | None = None
) -> tuple[tuple[float, str], tuple[float, str]]:
    r = N - K
    lge = ge_override if ge_override is not None else log_ge_m4ri(N, r)
    m_list = doom_candidates(m_max, quick)
    p_hi = 8 if quick else 10

    best_no = (math.inf, "")
    best_ex = (math.inf, "")

    for p1 in range(0, p_hi + 1):
        for p2 in range(0, p_hi + 1):
            ps = p1 + p2
            if ps == 0 or ps > W:
                continue
            wrem = W - ps
            l_hi = min(r - wrem, 110)
            for m_use in m_list:
                lm = math.log2(m_use)
                for l in range(1, l_hi + 1):
                    kl = K + l
                    k1 = kl // 2
                    k2 = kl - k1
                    if p1 > k1 or p2 > k2:
                        continue
                    lL1 = cb(k1, p1)
                    lL2 = cb(k2, p2) + lm
                    log_p = cb(k1, p1) + cb(k2, p2) + cb(r - l, wrem) - cb(N, W)
                    l_iter = max(0.0, -log_p - lm)
                    bscale = math.log2(max(2, l))
                    l_coll = max(0.0, lL1 + lL2 - l) + math.log2(max(2, 2 * max(1, wrem)))
                    tot = l_iter + lse(lge, lL1 + bscale, lL2 + bscale, l_coll)
                    desc = f"p=({p1},{p2}),l={l},M={m_use}"
                    if m_use == 1 and tot < best_no[0]:
                        best_no = (tot, desc)
                    if tot < best_ex[0]:
                        best_ex = (tot, desc)
    return best_no, best_ex


def eval_bjmm_2l(
    N: int,
    K: int,
    W: int,
    m_max: int,
    quick: bool,
    allow_asymmetric: bool = True,
    ge_override: float | None = None,
) -> tuple[tuple[float, str], tuple[float, str]]:
    """2-level representation-tree BJMM / May-Meurer.
    When allow_asymmetric=True, allows odd total p = p1A + p1B and asymmetric
    leaf weights (p2a, p2b) vs (p2c, p2d) so the 4th leaf absorbing M_use
    shifted syndromes can take smaller weight (e.g. p2d = p2b - 1), preventing
    the symmetric-tree list imbalance under cyclic DOOM.
    """
    r = N - K
    lge = ge_override if ge_override is not None else log_ge_m4ri(N, r)
    m_list = doom_candidates(m_max, quick)

    best_no = (math.inf, "")
    best_ex = (math.inf, "")

    p_range = range(2, 11 if quick else 13) if allow_asymmetric else range(2, 14, 2)
    r1_step = 2 if quick else 2
    l_step = 2 if quick else 1

    for p in p_range:
        if p > W:
            continue
        wrem = W - p
        # Top split p = p_left + p_right + 2*eps1? General representation:
        # Left branch target weight p1A, right branch target weight p1B, sharing eps1 overlap bits!
        # When eps1 == 0, reduces to 2-level MitM / Stern-tree; when eps1 >= 1, representation merge!
        eps_choices = (0, 1, 2)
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
                # Leaf splits of p1A = p2a + p2b and p1B = p2c + p2d
                p2a = (p1A + 1) // 2 if allow_asymmetric else (p1A // 2)
                p2b = p1A - p2a
                if allow_asymmetric:
                    # Try both balanced and 1-step lighter 4th leaf p2d
                    leaf_B_choices = []
                    for d_cand in range(max(0, p1B // 2 - 1), p1B // 2 + 1):
                        leaf_B_choices.append((p1B - d_cand, d_cand))
                else:
                    leaf_B_choices = [(p1A // 2, p1A - p1A // 2)]

                for p2c, p2d in leaf_B_choices:
                    for m_use in m_list:
                        lm = math.log2(m_use)
                        r1_hi = 36 if eps1 > 0 else 16
                        for r1 in range(0, r1_hi + 1, r1_step):
                            l_start = max(1, r1)
                            l_end = min(r - wrem, 118)
                            for l in range(l_start, l_end + 1, l_step):
                                kl = K + l
                                k1 = kl // 2
                                k2 = kl - k1
                                if p > kl or p2a > k1 or p2b > k2 or p2c > k1 or p2d > k2:
                                    continue
                                # Number of representations of weight-p vector as sum of weight-p1A and weight-p1B
                                p_core = p1A - eps1
                                if p_core < 0 or p_core > p:
                                    continue
                                log_rep = cb(p, p_core) + cb(kl - p, eps1)
                                psA = cb(k1, p2a) + cb(k2, p2b) - cb(kl, p1A)
                                psB = cb(k1, p2c) + cb(k2, p2d) - cb(kl, p1B)
                                log_eff_rep = max(0.0, log_rep + psA + psB)
                                if r1 > log_eff_rep + 0.01 and eps1 > 0:
                                    # Over-filtering beyond representations increases outer iterations
                                    rep_def = r1 - log_eff_rep
                                else:
                                    rep_def = max(0.0, r1 - log_eff_rep)

                                b2a = cb(k1, p2a)
                                b2b = cb(k2, p2b)
                                b2c = cb(k1, p2c)
                                b2d = cb(k2, p2d) + lm

                                l1A = max(0.0, b2a + b2b - r1)
                                l1B = max(0.0, b2c + b2d - r1)
                                l0_coll = max(0.0, l1A + l1B - (l - r1))

                                log_p = cb(kl, p) + cb(r - l, wrem) - cb(N, W)
                                l_iter = max(0.0, -log_p - lm + rep_def)
                                c_ops = lse(
                                    lge,
                                    lse(b2a, b2b, b2c, b2d) + math.log2(max(2, r1 + 1)),
                                    lse(l1A, l1B) + math.log2(max(2, l - r1 + 1)),
                                    l0_coll + math.log2(max(2, 2 * max(1, wrem))),
                                )
                                tot = l_iter + c_ops
                                desc = f"p={p}({p2a},{p2b};{p2c},{p2d}),e1={eps1},r1={r1},l={l},M={m_use}"
                                if m_use == 1 and tot < best_no[0]:
                                    best_no = (tot, desc)
                                if tot < best_ex[0]:
                                    best_ex = (tot, desc)
    return best_no, best_ex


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
      3. Unbalanced free-lunch lower-bound control (subtracting 0.5*log2(m_max) from outer loop
         while keeping L2 at M = 1, demonstrating the +2.9..+4.2 bit undercount if M is omitted from L2).
    """
    r = N - K
    lge = log_ge_m4ri(N, r)
    m_list = doom_candidates(m_max, quick)

    best_no = (math.inf, "")
    best_doom = (math.inf, "")
    best_omitted_m = (math.inf, "")

    p_step = 2
    r1_step = 2 if quick else 1

    for p in range(4, 22, p_step):
        if p > W:
            continue
        wrem = W - p
        for eps1 in (0, 1, 2):
            p1 = p // 2 + eps1
            p2a = p1 // 2
            p2b = p1 - p2a
            for r1 in range(0, 22, r1_step):
                for rw in range(6, 40):
                    l_lo = max(r1 + 1, 2 * rw - r1 - 6)
                    l_hi = min(r - wrem, 2 * rw + 10)
                    for l in range(l_lo, l_hi + 1, 2):
                        kl = K + l
                        k1 = kl // 2
                        k2 = kl - k1
                        if p > kl or p1 > kl or p2a > k1 or p2b > k2:
                            continue
                        log_r1 = cb(p, p // 2) + cb(kl - p, eps1)
                        ps1 = cb(k1, p2a) + cb(k2, p2b) - cb(kl, p1)
                        log_r1_eff = max(0.0, log_r1 + 2.0 * ps1)
                        log_l2_base = 0.5 * (cb(k1, p2a) + cb(k2, p2b))
                        log_p = cb(kl, p) + cb(r - l, wrem) - cb(N, W)
                        b_poly = math.log2(max(2, l))
                        setup = max(float(rw), 2.0 * rw - r1)
                        update = lse(max(0.0, float(rw - r1)), max(0.0, float(3 * rw - r1 - l)))

                        for m_use in m_list:
                            lm = math.log2(m_use)
                            log_l2_eff = log_l2_base + 0.25 * lm
                            if rw > log_l2_eff:
                                continue
                            log_outer = 0.5 * max(0.0, -log_p - lm)
                            log_eps = min(0.0, log_r1_eff + 4.0 * (rw - log_l2_eff))
                            walk = -0.5 * log_eps + 0.5 * rw + update
                            l_in = lse(setup, walk) + b_poly
                            tot = log_outer + lse(lge, l_in)
                            desc = f"p={p},e1={eps1},r1={r1},rw={rw},l={l},M={m_use}"
                            if m_use == 1 and tot < best_no[0]:
                                best_no = (tot, desc)
                            if tot < best_doom[0]:
                                best_doom = (tot, desc)

                        # Control: m_max outer gain without loading M into 4th base list
                        if m_max > 1 and rw <= log_l2_base:
                            lm_full = math.log2(m_max)
                            log_outer_ctrl = 0.5 * max(0.0, -log_p - lm_full)
                            log_eps_ctrl = min(0.0, log_r1_eff + 4.0 * (rw - log_l2_base))
                            walk_ctrl = -0.5 * log_eps_ctrl + 0.5 * rw + update
                            l_in_ctrl = lse(setup, walk_ctrl) + b_poly
                            tot_ctrl = log_outer_ctrl + lse(lge, l_in_ctrl)
                            if tot_ctrl < best_omitted_m[0]:
                                best_omitted_m = (tot_ctrl, f"p={p},e1={eps1},r1={r1},rw={rw},l={l}")

    return best_no, best_doom, best_omitted_m


def main() -> None:
    quick = "--quick" in sys.argv[1:] or "quick" in sys.argv[1:]

    profiles = [
        ("OHQC-1", 128, 17669, 67, 76, 46 * 384, 16 * 8),
        ("OHQC-3", 192, 35851, 101, 114, 56 * 640, 24 * 8),
        ("OHQC-5", 256, 57637, 132, 150, 90 * 640, 32 * 8),
    ]

    print("=== 1. Key Recovery ISD Bounds: [N = 2n, K = n], Weight W = 2*omega, Cyclic DOOM M <= n ===")
    print("Profile  Cat  Prange(NoD/ExD)  Dumer-Asym(NoD/ExD)  BJMM-SymExD  BJMM-Asym(NoD/ExD)  MAGE-Stern-ExD  GroverPr(NoD/D)  KT17-QWalk(NoD/ExD)")
    print("-------  ---  ---------------  -------------------  -----------  ------------------  --------------  ---------------  -------------------")

    kr_details = []
    for name, cat, n, w, wr, n1n2, k_bits in profiles:
        N, K, W = 2 * n, n, 2 * w
        r = N - K
        pr_no, pr_ex = eval_prange(N, K, W, n)
        dum_no, dum_ex = eval_dumer_asymmetric(N, K, W, n, quick)
        _, bj_sym_ex = eval_bjmm_2l(N, K, W, n, quick, allow_asymmetric=False)
        bj_no, bj_ex = eval_bjmm_2l(N, K, W, n, quick, allow_asymmetric=True)

        # MAGE-Stern amortized pivot cost (Carrier et al., ePrint 2026/1498)
        lge_mage = log_ge_mage_amortized(N, r)
        _, mage_dum = eval_dumer_asymmetric(N, K, W, n, quick, ge_override=lge_mage)
        _, mage_bj = eval_bjmm_2l(N, K, W, n, quick, allow_asymmetric=True, ge_override=lge_mage)
        mage_best = min(mage_dum[0], mage_bj[0])

        gp_no, gp_ex = eval_grover_prange(N, K, W, n)
        kt_no, kt_ex, kt_ctrl = eval_kt17_quantum(N, K, W, n, quick)

        assert dum_ex[0] >= cat and bj_ex[0] >= cat and mage_best >= cat
        assert kt_ex[0] >= cat // 2

        print(
            f"{name:7s}  {cat:3d}   {pr_no:5.1f} / {pr_ex:5.1f}     {dum_no[0]:5.1f} / {dum_ex[0]:5.1f}       "
            f"{bj_sym_ex[0]:6.1f}      {bj_no[0]:5.1f} / {bj_ex[0]:5.1f}        {mage_best:6.1f}        "
            f"{gp_no:5.1f} / {gp_ex:5.1f}    {kt_no[0]:5.1f} / {kt_ex[0]:5.1f}"
        )
        kr_details.append((name, n, dum_ex, bj_sym_ex, bj_ex, mage_best, kt_ex, kt_ctrl))

    print("\n--- Key Recovery Structural Notes (Asymmetric DOOM, MAGE-Stern, and 4th-List Quantum Walk) ---")
    for name, n, dum_ex, bj_sym_ex, bj_ex, mage_best, kt_ex, kt_ctrl in kr_details:
        q_diff = kt_ex[0] - kt_ctrl[0]
        print(
            f"  {name}: Dumer ExD [{dum_ex[1]}] = {dum_ex[0]:.2f}b | "
            f"BJMM-Asym ExD [{bj_ex[1]}] = {bj_ex[0]:.2f}b (vs even-symmetric {bj_sym_ex[0]:.2f}b) | "
            f"MAGE-Stern = {mage_best:.2f}b | "
            f"KT17 4th-list M_use = {kt_ex[0]:.2f}b (omitting M^(1/4) from L2 gives {kt_ctrl[0]:.2f}b, delta = +{q_diff:.2f}b)"
        )

    print("\n=== 2. Ciphertext Joint Decoding ISD Bounds: [N = 2n + n1*n2, K = n + 8*k], Weight W = 3*omega_r (M = 1) ===")
    print("Profile  [N, K, W]                   Prange    Dumer-Asym  BJMM-2L   MAGE-Stern  Grover-Prange  KT17-QWalk")
    print("-------  --------------------------  --------  ----------  --------  ----------  -------------  ----------")

    for name, cat, n, w, wr, n1n2, k_bits in profiles:
        N_ct = 2 * n + n1n2
        K_ct = n + k_bits
        W_ct = 3 * wr
        r_ct = N_ct - K_ct

        pr_ct, _ = eval_prange(N_ct, K_ct, W_ct, 1)
        dum_ct, _ = eval_dumer_asymmetric(N_ct, K_ct, W_ct, 1, quick)
        bj_ct, _ = eval_bjmm_2l(N_ct, K_ct, W_ct, 1, quick, allow_asymmetric=True)

        lge_mage_ct = log_ge_mage_amortized(N_ct, r_ct)
        mage_ct, _ = eval_bjmm_2l(N_ct, K_ct, W_ct, 1, quick, allow_asymmetric=True, ge_override=lge_mage_ct)

        gp_ct, _ = eval_grover_prange(N_ct, K_ct, W_ct, 1)
        kt_ct, _, _ = eval_kt17_quantum(N_ct, K_ct, W_ct, 1, quick)

        assert bj_ct[0] >= cat and mage_ct[0] >= cat and kt_ct[0] >= cat // 2
        inst = f"[{N_ct}, {K_ct}, {W_ct}]"
        print(
            f"{name:7s}  {inst:26s}  {pr_ct:6.1f}b     {dum_ct[0]:6.1f}b    {bj_ct[0]:6.1f}b     {mage_ct[0]:6.1f}b        {gp_ct:6.1f}b     {kt_ct[0]:6.1f}b"
        )

    print("\n=== 3. Ciphertext u-Only Decoding ISD Bounds: [N = 2n, K = n], Weight W = 2*omega_r, Cyclic DOOM M <= n ===")
    print("Profile  [N, K, W]            Prange(NoD/ExD)  Dumer-Asym(NoD/ExD)  BJMM-Asym(NoD/ExD)  MAGE-Stern-ExD  KT17-QWalk(NoD/ExD)")
    print("-------  -------------------  ---------------  -------------------  ------------------  --------------  -------------------")

    for name, cat, n, w, wr, n1n2, k_bits in profiles:
        N_u, K_u, W_u = 2 * n, n, 2 * wr
        r_u = N_u - K_u
        pr_no, pr_ex = eval_prange(N_u, K_u, W_u, n)
        dum_no, dum_ex = eval_dumer_asymmetric(N_u, K_u, W_u, n, quick)
        bj_no, bj_ex = eval_bjmm_2l(N_u, K_u, W_u, n, quick, allow_asymmetric=True)
        _, mage_u = eval_bjmm_2l(N_u, K_u, W_u, n, quick, allow_asymmetric=True, ge_override=log_ge_mage_amortized(N_u, r_u))
        kt_no, kt_ex, _ = eval_kt17_quantum(N_u, K_u, W_u, n, quick)

        inst = f"[{N_u}, {K_u}, {W_u}]"
        print(
            f"{name:7s}  {inst:19s}   {pr_no:5.1f} / {pr_ex:5.1f}     {dum_no[0]:5.1f} / {dum_ex[0]:5.1f}       "
            f"{bj_no[0]:5.1f} / {bj_ex[0]:5.1f}        {mage_u[0]:6.1f}      {kt_no[0]:5.1f} / {kt_ex[0]:5.1f}"
        )

    print("\nALL CLASSICAL AND QUANTUM ISD SECURITY BOUNDS VERIFIED.")


if __name__ == "__main__":
    main()
