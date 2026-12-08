#!/usr/bin/env python3
"""Exact Decryption Failure Rate (DFR) verification for OHQC-1, OHQC-3, and OHQC-5:
  1. Exact coordinate bit-error rate p* via hypergeometric odd-overlap parity.
  2. Inner Dup_m-RM(1, 7) weight enumerator A_w (HQC specification Proposition 6.1.4)
     with exact Lemma 6.2 uniform-codeword 2-way tie-breaking (1/2 failure on ties)
     vs strict-inequality tie omission control.
  3. Model 1 (independent coordinate/block model, HQC specification Theorem 6.1) vs
     Model 2 (Bitzer et al., EUROCRYPT 2026: exact integer product sum constraint
     sum_i (Z(x) * Z(r2))_i = omega * omega_r via exponentially tilted FFT and
     fundamental decoding domain generating functions), reproducing:
       - OHQC-1: Var reduction 3991.3 -> 2980.9, DFR = 2^-127.9 (< 2^-127)
       - OHQC-3: Var reduction 8292.9 -> 6539.6, DFR = 2^-196.4 (< 2^-192)
       - OHQC-5: Var reduction 13499.6 -> 10980.7, DFR = 2^-257.0 (< 2^-256).

Usage:
    python3 analysis/py/dfr_model2.py [--quick]
"""

import math
import sys
import numpy as np

MAXN = 200000
LOG2_FACT = np.zeros(MAXN + 1, dtype=np.float64)
for _i in range(1, MAXN + 1):
    LOG2_FACT[_i] = LOG2_FACT[_i - 1] + math.log2(_i)


def log2_binom(n: int, k: int) -> float:
    if k < 0 or k > n:
        return -math.inf
    return float(LOG2_FACT[n] - LOG2_FACT[k] - LOG2_FACT[n - k])


def log2_sum_exp_np(arr: np.ndarray) -> float:
    m = float(np.max(arr))
    if m == -math.inf:
        return -math.inf
    return float(m + np.log2(np.sum(np.exp2(arr - m))))


def exact_ber(n: int, w: int, wr: int, we: int) -> tuple[list[float], float, float]:
    denom = log2_binom(n, wr)
    hj = [
        2.0 ** (log2_binom(w, j) + log2_binom(n - w, wr - j) - denom)
        for j in range(min(w, wr) + 1)
    ]
    p_tilde = sum(hj[1::2])
    p_t = 2.0 * p_tilde * (1.0 - p_tilde)
    pe = we / n
    p_star = p_t * (1.0 - pe) + (1.0 - p_t) * pe
    return hj, p_tilde, p_star


def prop_6_1_4_Aw(mult: int) -> np.ndarray:
    """HQC specification Proposition 6.1.4 & Lemma 6.2 inner Dup_m-RM(1, 7) error-pattern
    upper bound A_w, counting 2-way minimal-distance ties with exact factor 1/2
    for uniformly distributed inner codewords.
    """
    n_rm = 128 * mult
    di = 64 * mult
    half = di // 2
    log_Aw = np.full(n_rm + 1, -np.inf)
    c255_2 = 255.0 * 254.0 / 2.0
    for w in range(half, n_rm + 1):
        cap = log2_binom(n_rm, w)
        terms = []
        if 0 <= w - half <= di:
            terms.append(math.log2(255.0 / 2.0) + log2_binom(di, half) + log2_binom(di, w - half))
        for j in range(half + 1, di + 1):
            if 0 <= w - j <= di:
                terms.append(math.log2(255.0) + log2_binom(di, j) + log2_binom(di, w - j))
        for j in range(0, half + 1):
            rem = w - di + j
            if 0 <= rem <= half:
                terms.append(math.log2(0.5 * c255_2) + 3.0 * log2_binom(half, j) + log2_binom(half, rem))
        log_Aw[w] = min(cap, log2_sum_exp_np(np.array(terms)))
    return log_Aw


def strict_tie_omitted_control(n1: int, t1: int, mult: int, p_star: float) -> tuple[float, float]:
    """Negative-control calculation showing the effect of omitting w = d_i/2
    2-way ties (thr = d_i/2 + 1) on the inner symbol failure rate and RS tail.
    """
    n_rm = 128 * mult
    d_half = n_rm // 2
    thr = d_half // 2 + 1
    full_thr = d_half + 1
    lp = math.log2(p_star)
    lq = math.log2(1.0 - p_star)
    terms = []
    for w in range(thr, n_rm + 1):
        lpw = log2_binom(n_rm, w) + w * lp + (n_rm - w) * lq
        if w >= full_thr:
            terms.append(lpw)
            continue
        k_arr = np.arange(thr, min(w, d_half) + 1)
        sw = log2_sum_exp_np(
            LOG2_FACT[d_half] - LOG2_FACT[k_arr] - LOG2_FACT[d_half - k_arr]
            + LOG2_FACT[d_half] - LOG2_FACT[w - k_arr] - LOG2_FACT[d_half - (w - k_arr)]
            - log2_binom(n_rm, w)
        )
        terms.append(lpw + min(0.0, math.log2(254.0) + sw))
    log_psym = min(0.0, log2_sum_exp_np(np.array(terms)))
    psym = 2.0 ** log_psym
    l1mp = math.log2(1.0 - psym)
    rs_terms = np.array([log2_binom(n1, j) + j * log_psym + (n1 - j) * l1mp for j in range(t1 + 1, n1 + 1)])
    return log_psym, log2_sum_exp_np(rs_terms)


def model1_stats_and_dfr(n1: int, t1: int, mult: int, p_star: float) -> tuple[float, float, float, float]:
    n_rm = 128 * mult
    n1n2 = n1 * n_rm
    mean_m1 = n1n2 * p_star
    var_m1 = n1n2 * p_star * (1.0 - p_star)

    log_Aw = prop_6_1_4_Aw(mult)
    w_arr = np.arange(32 * mult, n_rm + 1)
    terms = log_Aw[w_arr] + w_arr * math.log2(p_star) + (n_rm - w_arr) * math.log2(1.0 - p_star)
    log_pi = log2_sum_exp_np(terms)
    pi = 2.0 ** log_pi
    l1mp = math.log2(1.0 - pi)
    rs_terms = np.array([log2_binom(n1, l) + l * log_pi + (n1 - l) * l1mp for l in range(t1 + 1, n1 + 1)])
    return mean_m1, var_m1, log_pi, log2_sum_exp_np(rs_terms)


def convolve_radial_fast(n: int, log_pa: np.ndarray, log_pb: np.ndarray, cutoff: float) -> np.ndarray:
    active_a = np.where(log_pa > cutoff)[0]
    active_b = np.where(log_pb > cutoff)[0]
    log_out = np.full(n + 1, -np.inf)
    lb_denom = LOG2_FACT[n] - LOG2_FACT[active_b] - LOG2_FACT[n - active_b]

    for a in active_a:
        la = log_pa[a]
        mask = (la + log_pb[active_b]) > cutoff
        bs = active_b[mask]
        if len(bs) == 0:
            continue
        lbs = la + log_pb[bs] - lb_denom[mask]
        centers = np.round(a * bs / n).astype(np.int64)
        rem_bits = max(4.0, float(la - cutoff) + 8.0)
        nsig = min(23.0, math.sqrt(2.0 * rem_bits * 0.69314718) + 2.5)
        max_var = max(1.0, (a * float(bs[-1]) / n) * (1.0 - a / n) * (1.0 - float(bs[0]) / n))
        span = int(min(a, max(40, math.ceil(nsig * math.sqrt(max_var)))))
        delta = np.arange(-span, span + 1, dtype=np.int64)[:, None]
        i_mat = centers[None, :] + delta
        valid = (i_mat >= 0) & (i_mat <= a) & (i_mat <= bs[None, :]) & ((bs[None, :] - i_mat) <= (n - a))
        i_s = np.where(valid, i_mat, 0)
        bmi = np.where(valid, bs[None, :] - i_s, 0)
        lp = (
            LOG2_FACT[a] - LOG2_FACT[i_s] - LOG2_FACT[a - i_s]
            + LOG2_FACT[n - a] - LOG2_FACT[bmi] - LOG2_FACT[(n - a) - bmi]
        )
        tot = np.where(valid, lbs[None, :] + lp, -np.inf)
        w_mat = a + bs[None, :] - 2 * i_mat
        good = tot > (cutoff - 5.0)
        if np.any(good):
            ws = w_mat[good]
            vs = tot[good]
            scale = float(np.max(vs)) - 500.0
            scaled = np.exp2(vs - scale)
            acc = np.bincount(ws, weights=scaled, minlength=n + 1)
            nz = np.where(acc > 0)[0]
            cand = scale + np.log2(acc[nz])
            cur = log_out[nz]
            mx = np.maximum(cur, cand)
            log_out[nz] = np.where(cur == -np.inf, cand, mx + np.log2(np.exp2(cur - mx) + np.exp2(cand - mx)))
    return log_out


def model2_stats_and_dfr(
    n: int, w: int, wr: int, we: int, n1: int, t1: int, mult: int, quick: bool
) -> tuple[float, float, float, float, float]:
    cutoff = -305.0 if quick else -330.0
    hj, p_tilde, _ = exact_ber(n, w, wr, we)
    s = w * wr
    N_fft = 16384 if s < 8000 else 32768

    j_idx = np.arange(len(hj), dtype=np.float64)
    hj_arr = np.array(hj)
    odd_m = j_idx % 2 == 1
    even_m = ~odd_m

    H_p = np.zeros(N_fft)
    H_p[: len(hj)] = hj_arr
    denom_zs = float(np.fft.irfft(np.fft.rfft(H_p) ** n, N_fft)[s])

    log_pm = np.full(n + 1, -np.inf)
    for m in range(s % 2, min(n, s) + 1, 2):
        lb = log2_binom(n, m) + m * math.log2(p_tilde) + (n - m) * math.log2(1.0 - p_tilde)
        if lb < cutoff:
            continue
        tau = 0.0
        for _ in range(7):
            ez = np.exp(np.clip(tau * j_idx, -500, 500)) * hj_arr
            So = np.sum(ez[odd_m])
            Se = np.sum(ez[even_m])
            Mo = np.sum(j_idx[odd_m] * ez[odd_m]) / So
            Me = np.sum(j_idx[even_m] * ez[even_m]) / Se
            Vo = np.sum((j_idx[odd_m] - Mo) ** 2 * ez[odd_m]) / So
            Ve = np.sum((j_idx[even_m] - Me) ** 2 * ez[even_m]) / Se
            f_v = m * Mo + (n - m) * Me - s
            df_v = m * Vo + (n - m) * Ve
            if abs(f_v) < 1e-8 or df_v <= 0:
                break
            tau -= f_v / df_v
        ez = np.exp(tau * j_idx) * hj_arr
        So = float(np.sum(ez[odd_m]))
        Se = float(np.sum(ez[even_m]))
        O_t = np.zeros(N_fft)
        E_t = np.zeros(N_fft)
        O_t[: len(hj)][odd_m] = ez[odd_m] / So
        E_t[: len(hj)][even_m] = ez[even_m] / Se
        c_tilt = float(np.fft.irfft((np.fft.rfft(O_t) ** m) * (np.fft.rfft(E_t) ** (n - m)), N_fft)[s])
        if c_tilt > 1e-12:
            log_num = (
                math.log2(c_tilt)
                + m * math.log2(So)
                + (n - m) * math.log2(Se)
                - (tau * s) / math.log(2.0)
            )
            log_pm[m] = log2_binom(n, m) + log_num - math.log2(denom_zs)

    # Single-product variance Var(omega(x * r2)) under Model 2 vs Model 1
    probs_m = np.where(log_pm > cutoff, np.exp2(np.maximum(log_pm, -500)), 0.0)
    ms = np.arange(n + 1, dtype=np.float64)
    mean_m = float(np.sum(ms * probs_m))
    var_prod_m2 = float(np.sum(((ms - mean_m) ** 2) * probs_m))
    var_prod_m1 = n * p_tilde * (1.0 - p_tilde)

    log_pt12 = convolve_radial_fast(n, log_pm, log_pm, cutoff)
    log_pe = np.full(n + 1, -np.inf)
    log_pe[we] = 0.0
    log_ptot = convolve_radial_fast(n, log_pt12, log_pe, cutoff)

    n1n2 = n1 * 128 * mult
    ell = n - n1n2
    log_ptrunc = np.full(n1n2 + 1, -np.inf)
    for W in np.where(log_ptot > cutoff)[0]:
        lW = log_ptot[W]
        lnW = log2_binom(n, W)
        for rd in range(max(0, W - n1n2), min(ell, W) + 1):
            u = W - rd
            v = lW + log2_binom(n1n2, u) + log2_binom(ell, rd) - lnW
            cur = log_ptrunc[u]
            log_ptrunc[u] = v if cur == -np.inf else max(cur, v) + math.log2(1.0 + 2.0 ** (-abs(cur - v)))

    probs_u = np.where(log_ptrunc > cutoff, np.exp2(np.maximum(log_ptrunc, -500)), 0.0)
    us = np.arange(n1n2 + 1, dtype=np.float64)
    mean_u = float(np.sum(us * probs_u))
    var_u = float(np.sum(((us - mean_u) ** 2) * probs_u))

    # Equation (9) via linearity of IRFFT across lam = t1+1..n1 over tilted p0 grid
    n_rm = 128 * mult
    log_Aw = prop_6_1_4_Aw(mult)
    log_dfr_u = np.full(n1n2 + 1, -np.inf)
    N_f2 = 1 << (n1n2 + 1).bit_length()
    j_rm = np.arange(n_rm + 1)

    p0_grid = np.linspace(0.35, 0.53, 10 if quick else 19)
    for p0 in p0_grid:
        lp0 = math.log2(p0)
        lq0 = math.log2(1.0 - p0)
        tot_j = np.exp2(LOG2_FACT[n_rm] - LOG2_FACT[j_rm] - LOG2_FACT[n_rm - j_rm] + j_rm * lp0 + (n_rm - j_rm) * lq0)
        u_j = np.where(log_Aw > -np.inf, np.exp2(np.maximum(log_Aw + j_rm * lp0 + (n_rm - j_rm) * lq0, -800)), 0.0)
        l_j = np.maximum(0.0, tot_j - u_j)
        su = float(u_j.sum())
        sl = float(l_j.sum())
        fUn = np.fft.rfft(u_j / su, N_f2)
        fLn = np.fft.rfft(l_j / sl, N_f2)
        lsu = math.log2(su)
        lsl = math.log2(sl)

        lam_list = []
        lw_list = []
        for lam in range(t1 + 1, n1 + 1):
            lw = log2_binom(n1, lam) + lam * lsu + (n1 - lam) * lsl
            if lw > cutoff:
                lam_list.append(lam)
                lw_list.append(lw)
        if not lam_list:
            continue

        c_max = max(lw_list)
        F_sum = np.zeros_like(fUn)
        for lam, lw in zip(lam_list, lw_list):
            if lw - c_max > -60.0:
                F_sum += (2.0 ** (lw - c_max)) * (fUn ** lam) * (fLn ** (n1 - lam))

        poly_sum = np.fft.irfft(F_sum, N_f2)[: n1n2 + 1]
        good_p = poly_sum > 1e-11
        if not np.any(good_p):
            continue
        uidx = np.where(good_p)[0]
        acc_vals = c_max + np.log2(poly_sum[uidx])
        cand = np.minimum(
            0.0,
            acc_vals
            - uidx * lp0
            - (n1n2 - uidx) * lq0
            - (LOG2_FACT[n1n2] - LOG2_FACT[uidx] - LOG2_FACT[n1n2 - uidx]),
        )
        log_dfr_u[uidx] = np.maximum(log_dfr_u[uidx], cand)

    both = (log_ptrunc > cutoff) & (log_dfr_u > -np.inf)
    ldfr_m2 = log2_sum_exp_np(log_ptrunc[both] + log_dfr_u[both])
    return var_prod_m1, var_prod_m2, mean_u, var_u, ldfr_m2


def main() -> None:
    quick = "--quick" in sys.argv[1:] or "quick" in sys.argv[1:]

    params = [
        ("OHQC-1", 17669, 67, 76, 76, 46, 16, 15, 3, -127.0, -127.9),
        ("OHQC-3", 35851, 101, 114, 114, 56, 24, 16, 5, -192.0, -196.4),
        ("OHQC-5", 57637, 132, 150, 150, 90, 32, 29, 5, -256.0, -257.0),
    ]

    print("=== 1. Inner Dup_m-RM(1, 7) Decoder Bound & Lemma 6.2 Tie-Breaking Audit ===")
    print("Profile   p* Exact    [n2, 8, d_i]   Prop 6.1.4 pi (1/2 ties)   Tie-Omitted Control   Model 1 DFR (Thm 6.1)")
    print("-------   --------    ------------   ------------------------   -------------------   ---------------------")

    m1_cache = {}
    for name, n, w, wr, we, n1, k1, t1, mult, _, _ in params:
        _, _, p_star = exact_ber(n, w, wr, we)
        mean_m1, var_m1, lpi_m1, ldfr_m1 = model1_stats_and_dfr(n1, t1, mult, p_star)
        lps_omit, ldfr_omit = strict_tie_omitted_control(n1, t1, mult, p_star)
        m1_cache[name] = (p_star, mean_m1, var_m1, lpi_m1, ldfr_m1, ldfr_omit)
        rm_desc = f"[{128 * mult}, 8, {64 * mult}]"
        print(
            f"{name:7s}   {p_star:.6f}    {rm_desc:12s}   2^{lpi_m1:7.2f}                  2^{lps_omit:7.2f} (omits d_i/2)   2^{ldfr_m1:7.2f}"
        )

    print("\n=== 2. Truncated Error Variance & Concatenated DFR: Model 1 vs Model 2 (Bitzer et al. EUROCRYPT 2026) ===")
    print("Profile   Var(x*r2) M1->M2     Trunc Mean (M1 / M2)     Trunc Var (M1 -> M2)      Model 1 DFR   Model 2 DFR   Target Ceiling")
    print("-------   -----------------    --------------------     ----------------------    -----------   -----------   --------------")

    for name, n, w, wr, we, n1, k1, t1, mult, ceiling, ref_m2 in params:
        _, mean_m1, var_m1, _, ldfr_m1, _ = m1_cache[name]
        vp_m1, vp_m2, mean_m2, var_m2, ldfr_m2 = model2_stats_and_dfr(n, w, wr, we, n1, t1, mult, quick)

        assert ldfr_m2 < ceiling, f"{name} Model 2 DFR 2^{ldfr_m2:.2f} failed ceiling 2^{ceiling}"
        assert abs(ldfr_m2 - ref_m2) < 0.25, f"{name} Model 2 DFR {ldfr_m2:.2f} drifted from {ref_m2:.2f}"
        if name == "OHQC-1":
            assert abs(var_m1 - 3991.3) < 0.2 and abs(var_m2 - 2980.9) < 0.5

        print(
            f"{name:7s}   {vp_m1:6.1f} -> {vp_m2:6.1f}    {mean_m1:7.1f} / {mean_m2:7.1f}       "
            f"{var_m1:7.1f} -> {var_m2:7.1f}      2^{ldfr_m1:7.2f}     2^{ldfr_m2:6.1f}      < 2^{int(ceiling)} (PASS)"
        )

    print("\nALL MODEL 1 AND MODEL 2 DFR INVARIANTS VERIFIED.")


if __name__ == "__main__":
    main()
