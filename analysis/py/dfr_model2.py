#!/usr/bin/env python3
"""Exact Decryption Failure Rate (DFR) and Coset-Equivariance Verification
for OHQC-1, OHQC-3, and OHQC-5 (OHQC-M weights + Soft-Margin GMD-RS):
  1. Exact coordinate bit-error rate p* via hypergeometric odd-overlap parity,
     Proposition 6.1.4 + Lemma 6.2 inner Dup_m-RM(1, 7) tie-breaking (1/2 failure
     on 2-way ties), and Strassen 1D total-order stochastic-dominance single-block
     soft-margin PMFs across all 97 (m = 3) and 161 (m = 5) exact uncoarsened
     margin buckets.
  2. Model 1 (independent coordinate/block baseline) vs Model 2 (Bitzer et al.,
     EUROCRYPT 2026: exact integer product sum sum_i (Z(x) * Z(r2))_i = omega * omega_r),
     evaluating both Hard-Decision BM-RS and Certified Soft-Margin GMD-RS Upper
     Bounds P_DFR <= P_Forney_fail + P_ML_disp via gauge-rescaled ldexp complex
     Cauchy contour integration + Chernoff envelope and the global concatenated
     Maximum-Likelihood displacement union bound (P_ML_disp <= 2^-256.94 /
     2^-293.12 / 2^-485.76), certifying:
       - OHQC-1 (73/76, 76): Certified GMD-RS Model 2 DFR <= 2^-138.52 (< 2^-128)
       - OHQC-3 (109/116, 116): Certified GMD-RS Model 2 DFR <= 2^-204.57 (< 2^-192)
       - OHQC-5 (141/152, 152): Certified GMD-RS Model 2 DFR <= 2^-263.31 (< 2^-256).
  3. Machine-verified coset equivariance of inner (rx, margin) across all 256
     Dup_m-RM(1, 7) codewords (including forced 2-way/multi-way ties margin == 0)
     and full concatenated Decode_GMD(Encode(m) ^ e') == m ^ Decode_GMD(e') across
     OHQC-1, OHQC-3, and OHQC-5 (including rescue beyond hard radius t = 15/16/29).

Usage:
    python3 analysis/py/dfr_model2.py [--quick]
"""

import math
import sys
import numpy as np

MAXN = 220000
LOG2_FACT = np.zeros(MAXN + 1, dtype=np.float64)
for _i in range(1, MAXN + 1):
    LOG2_FACT[_i] = LOG2_FACT[_i - 1] + math.log2(_i)


def log2_binom(n: int, k: int) -> float:
    if k < 0 or k > n:
        return -math.inf
    return float(LOG2_FACT[n] - LOG2_FACT[k] - LOG2_FACT[n - k])


def log2_add(a: float, b: float) -> float:
    if a == -math.inf:
        return b
    if b == -math.inf:
        return a
    mx = max(a, b)
    return mx + math.log2(1.0 + 2.0 ** (-abs(a - b)))


def log2_sum_exp_np(arr: np.ndarray) -> float:
    if len(arr) == 0:
        return -math.inf
    m = float(np.max(arr))
    if m == -math.inf:
        return -math.inf
    return float(m + np.log2(np.sum(np.exp2(arr - m))))


def natural_cubic_spline_eval(
    x_nodes: np.ndarray, y_nodes: np.ndarray, x_eval: np.ndarray
) -> np.ndarray:
    """Pure-NumPy natural cubic spline evaluator (zero external dependencies)."""
    k = len(x_nodes)
    h = np.diff(x_nodes)
    dy = np.diff(y_nodes) / h
    mat = np.zeros((k, k), dtype=np.float64)
    rhs = np.zeros(k, dtype=np.float64)
    mat[0, 0] = 1.0
    mat[-1, -1] = 1.0
    for i in range(1, k - 1):
        mat[i, i - 1] = h[i - 1]
        mat[i, i] = 2.0 * (h[i - 1] + h[i])
        mat[i, i + 1] = h[i]
        rhs[i] = 6.0 * (dy[i] - dy[i - 1])
    m2 = np.linalg.solve(mat, rhs)
    idx = np.clip(np.searchsorted(x_nodes, x_eval, side="right") - 1, 0, k - 2)
    hi = h[idx]
    dx_l = x_eval - x_nodes[idx]
    dx_r = x_nodes[idx + 1] - x_eval
    return (
        m2[idx] * (dx_r ** 3) / (6.0 * hi)
        + m2[idx + 1] * (dx_l ** 3) / (6.0 * hi)
        + (y_nodes[idx] - m2[idx] * (hi ** 2) / 6.0) * (dx_r / hi)
        + (y_nodes[idx + 1] - m2[idx + 1] * (hi ** 2) / 6.0) * (dx_l / hi)
    )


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
    """HQC specification Proposition 6.1.4 & Lemma 6.2 inner Dup_m-RM(1, 7)
    error-pattern upper bound A_w, counting 2-way minimal-distance ties with
    exact factor 1/2 over uniformly distributed inner codewords.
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


def single_block_margin_ub(mult: int) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Strassen 1D total-order stochastic-dominance single-block margin PMF
    across all B = 64*mult/2 + 1 (97 for m = 3, 161 for m = 5) exact uncoarsened
    margin buckets (Walsh margin = 2 * mu in {0, 4, 8, ..., 128*mult}):
      - Under badness ordering (err=1, high margin) > (err=1, low margin) >
        (err=0, low margin) > (err=0, high margin), upper-bounding S_err(mu) =
        P(err, half_margin >= mu) and F_ok(mu) = P(ok, half_margin <= mu)
        yields a dominating 1D distribution whose order-statistic failure
        probability strictly upper-bounds true FHT-128 GMD-RS failure at every
        block weight w.
    """
    n_rm = 128 * mult
    di = 64 * mult
    mu_grid = np.arange(0, di + 1, 2, dtype=np.int64)
    B = len(mu_grid)
    log_Aw = prop_6_1_4_Aw(mult)

    p_ok = np.zeros((n_rm + 1, B), dtype=np.float64)
    p_err = np.zeros((n_rm + 1, B), dtype=np.float64)

    for w in range(n_rm + 1):
        l_denom = log2_binom(n_rm, w)
        perr_tot = 0.0 if log_Aw[w] == -np.inf else min(1.0, 2.0 ** (log_Aw[w] - l_denom))
        pok_tot = 1.0 - perr_tot

        k_max = min(w, di)
        ks = np.arange(0, k_max + 1)
        log_hk = (
            LOG2_FACT[di] - LOG2_FACT[ks] - LOG2_FACT[di - ks]
            + LOG2_FACT[di] - LOG2_FACT[w - ks] - LOG2_FACT[di - (w - ks)]
            - l_denom
        )

        S_err = np.zeros(B + 1, dtype=np.float64)
        S_err[0] = perr_tot
        if perr_tot > 0.0:
            base_m0 = abs(di - w)
            for b in range(1, B):
                mu = int(mu_grid[b])
                antip = 1.0 if (w >= di + mu) else 0.0
                T = base_m0 + mu
                k_thr = (w + T + 1) // 2
                if k_thr <= k_max:
                    l_tail = math.log2(254.0) + log2_sum_exp_np(log_hk[k_thr:])
                    ub = antip + (2.0 ** l_tail if l_tail < 0.0 else 1.0)
                else:
                    ub = antip
                S_err[b] = min(S_err[b - 1], ub)
        for b in range(B):
            p_err[w, b] = max(0.0, S_err[b] - S_err[b + 1])

        F_ok = np.zeros(B, dtype=np.float64)
        if pok_tot > 0.0:
            if w >= di:
                F_ok[:] = pok_tot
            else:
                m0 = di - w
                for b in range(B):
                    mu = int(mu_grid[b])
                    if mu >= m0:
                        F_ok[b] = pok_tot
                    else:
                        T = m0 - mu
                        k_thr = (w + T + 1) // 2
                        if k_thr <= k_max:
                            l_tail = math.log2(254.0) + log2_sum_exp_np(log_hk[k_thr:])
                            ub = 2.0 ** l_tail if l_tail < 0.0 else 1.0
                        else:
                            ub = 0.0
                        F_ok[b] = min(pok_tot, ub)
                F_ok = np.maximum.accumulate(F_ok)
                F_ok[B - 1] = pok_tot
            p_ok[w, 0] = F_ok[0]
            for b in range(1, B):
                p_ok[w, b] = max(0.0, F_ok[b] - F_ok[b - 1])

    # Verify total probability conservation and monotone badness dominance invariants
    row_sums = np.sum(p_ok + p_err, axis=1)
    assert np.all(np.abs(row_sums - 1.0) < 1e-12)
    assert np.all(p_ok >= 0.0) and np.all(p_err >= 0.0)
    return mu_grid, p_ok, p_err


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


def bucket_dp_batch(
    n1: int, D: int, S_set: set[int], pok_batch: np.ndarray, perr_batch: np.ndarray
) -> np.ndarray:
    """Batched ldexp-scaled real order-statistic DP over P grid points simultaneously.
    pok_batch, perr_batch have shape (P, B); returns log2 failure probability array (P,).
    """
    P, B = pok_batch.shape
    max_e = D // 2
    dead_e = max_e + 1
    tot_b = pok_batch + perr_batch
    R = np.cumsum(tot_b, axis=1)

    succ_mask = np.zeros((n1 + 1, dead_e + 1), dtype=bool)
    for k in range(n1 + 1):
        s = n1 - k
        if s in S_set:
            for e in range(max_e + 1):
                if 2 * e + s <= D:
                    succ_mask[k, e] = True

    binom_mat = np.zeros((n1 + 1, n1 + 1), dtype=np.float64)
    for m in range(n1 + 1):
        for c in range(m + 1):
            binom_mat[m, c] = 2.0 ** log2_binom(m, c)

    dp_mant = np.zeros((P, n1 + 1, dead_e + 1), dtype=np.float64)
    dp_mant[:, 0, 0] = 1.0
    dp_exp = np.zeros(P, dtype=np.float64)
    ks_all = np.arange(n1 + 1)

    for b in range(B - 1, -1, -1):
        rb = R[:, b]
        tb = tot_b[:, b]
        if float(np.max(tb)) <= 0.0:
            continue
        active_p = (rb > 0.0) & (tb > 0.0)
        p_bkt = np.where(active_p, np.minimum(1.0, tb / np.where(active_p, rb, 1.0)), 0.0)
        q_rem = np.maximum(0.0, 1.0 - p_bkt)
        r0 = np.where(active_p, pok_batch[:, b] / np.where(active_p, tb, 1.0), 1.0)
        r1 = np.where(active_p, perr_batch[:, b] / np.where(active_p, tb, 1.0), 0.0)

        p_pow = p_bkt[:, None] ** ks_all[None, :]
        q_pow = q_rem[:, None] ** ks_all[None, :]

        new_mant = dp_mant * q_pow[:, n1 - ks_all, None]
        prev = dp_mant[:, :n1, :]

        for c in range(1, n1 + 1):
            if float(np.max(prev)) == 0.0:
                break
            m_len = n1 - c + 1
            nxt = np.zeros_like(prev)
            nxt[:, :, dead_e] = prev[:, :, dead_e] + prev[:, :, max_e] * r1[:, None]
            nxt[:, :, :dead_e] = prev[:, :, :dead_e] * r0[:, None, None]
            nxt[:, :, 1:dead_e] += prev[:, :, :max_e] * r1[:, None, None]
            nxt[:, succ_mask[c : n1 + 1]] = 0.0

            ks0 = ks_all[:m_len]
            m_rems = n1 - ks0
            coef = binom_mat[m_rems, c][None, :] * p_pow[:, c : c + 1] * q_pow[:, m_rems - c]
            contrib = nxt * coef[:, :, None]
            new_mant[:, c : n1 + 1, :] += contrib
            if float(np.max(contrib)) < 1e-18 * float(np.max(new_mant)) and c > 3:
                break
            prev = nxt[:, :-1, :]

        mx = np.max(new_mant, axis=(1, 2))
        pos = mx > 0.0
        _, sh = np.frexp(np.where(pos, mx, 1.0))
        dp_mant = np.where(pos[:, None, None], new_mant * np.exp2(-sh.astype(np.float64))[:, None, None], 0.0)
        dp_exp = np.where(pos, dp_exp + sh, -math.inf)

    tot_end = np.sum(dp_mant[:, n1, :], axis=1)
    return np.where((tot_end > 0.0) & np.isfinite(dp_exp), dp_exp + np.log2(np.maximum(tot_end, 1e-300)), -math.inf)


def convolve_radial_fast(
    n: int, log_pa: np.ndarray, log_pb: np.ndarray, cutoff: float, symmetric: bool = False
) -> np.ndarray:
    active_a = np.where(log_pa > cutoff)[0]
    active_b = np.where(log_pb > cutoff)[0]
    if len(active_a) > len(active_b) and not symmetric:
        log_pa, log_pb = log_pb, log_pa
        active_a, active_b = active_b, active_a
    log_out = np.full(n + 1, -math.inf)
    if len(active_a) == 0 or len(active_b) == 0:
        return log_out
    max_lb = float(np.max(log_pb[active_b]))
    lb_denom = LOG2_FACT[n] - LOG2_FACT[active_b] - LOG2_FACT[n - active_b]

    for a in active_a:
        la = float(log_pa[a])
        if la + max_lb <= cutoff:
            continue
        if symmetric:
            mask = ((la + log_pb[active_b]) > cutoff) & (active_b >= a)
        else:
            mask = (la + log_pb[active_b]) > cutoff
        bs = active_b[mask]
        if len(bs) == 0:
            continue
        lbs = la + log_pb[bs] - lb_denom[mask]
        if symmetric:
            lbs = lbs + np.where(bs > a, 1.0, 0.0)
        centers = np.round(a * bs / n).astype(np.int64)
        rem_bits = max(3.0, la + float(np.max(log_pb[bs])) - cutoff + 4.0)
        nsig = min(21.0, math.sqrt(2.0 * rem_bits * 0.69314718) + 2.0)
        max_var = max(1.0, (a * float(bs[-1]) / n) * (1.0 - a / n) * (1.0 - float(bs[0]) / n))
        span = int(min(a, max(32, math.ceil(nsig * math.sqrt(max_var)))))
        delta = np.arange(-span, span + 1, dtype=np.int64)[:, None]
        i_mat = centers[None, :] + delta
        valid = (i_mat >= 0) & (i_mat <= a) & (i_mat <= bs[None, :]) & ((bs[None, :] - i_mat) <= (n - a))
        i_s = np.where(valid, i_mat, 0)
        bmi = np.where(valid, bs[None, :] - i_s, 0)
        lp = (
            LOG2_FACT[a] - LOG2_FACT[i_s] - LOG2_FACT[a - i_s]
            + LOG2_FACT[n - a] - LOG2_FACT[bmi] - LOG2_FACT[(n - a) - bmi]
        )
        tot = np.where(valid, lbs[None, :] + lp, -math.inf)
        w_mat = a + bs[None, :] - 2 * i_mat
        good = tot > (cutoff - 4.0)
        if np.any(good):
            ws = w_mat[good]
            vs = tot[good]
            w_min = int(np.min(ws))
            w_max = int(np.max(ws))
            scale = float(np.max(vs)) - 500.0
            acc = np.bincount(ws - w_min, weights=np.exp2(vs - scale), minlength=w_max - w_min + 1)
            nz_rel = np.where(acc > 0)[0]
            nz = nz_rel + w_min
            cand = scale + np.log2(acc[nz_rel])
            cur = log_out[nz]
            mx = np.maximum(cur, cand)
            log_out[nz] = np.where(cur == -math.inf, cand, mx + np.log2(np.exp2(cur - mx) + np.exp2(cand - mx)))
    return log_out


def compute_model2_ptrunc(
    n: int, w: int, wr: int, we: int, n1: int, mult: int, cutoff: float
) -> tuple[float, float, float, float, np.ndarray]:
    """Bitzer et al. (EUROCRYPT 2026) Model 2 truncated error-weight distribution
    via exponentially tilted wrapped FFT and natural cubic spline interpolation.
    Returns (var_prod_m1, var_prod_m2, mean_u_m2, var_u_m2, log_ptrunc).
    """
    hj, p_tilde, _ = exact_ber(n, w, wr, we)
    s = w * wr
    N_wrap = 4096
    s_mod = s % N_wrap

    j_idx = np.arange(len(hj), dtype=np.float64)
    hj_arr = np.array(hj)
    odd_m = j_idx % 2 == 1
    even_m = ~odd_m
    j_mod = np.arange(len(hj), dtype=np.int64) % N_wrap

    H_p = np.zeros(N_wrap)
    np.add.at(H_p, j_mod, hj_arr)
    denom_zs = float(np.fft.irfft(np.fft.rfft(H_p) ** n, N_wrap)[s_mod])
    log_denom_zs = math.log2(denom_zs)

    m_cands = np.arange(s % 2, min(n, s) + 1, 2, dtype=np.int64)
    lbs_all = (
        LOG2_FACT[n] - LOG2_FACT[m_cands] - LOG2_FACT[n - m_cands]
        + m_cands * math.log2(p_tilde) + (n - m_cands) * math.log2(1.0 - p_tilde)
    )
    act_idx = np.where(lbs_all >= (cutoff - 12.0))[0]
    log_pm = np.full(n + 1, -math.inf)

    if len(act_idx) > 0:
        m_act = m_cands[act_idx]
        lb_act = lbs_all[act_idx]
        if len(m_act) <= 70:
            node_pos = np.arange(len(m_act))
        else:
            node_pos = np.unique(np.linspace(0, len(m_act) - 1, 65).round().astype(np.int64))

        node_m = []
        node_corr = []
        tau = 0.0
        for pos in node_pos:
            m = int(m_act[pos])
            for _ in range(8):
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
            ez = np.exp(np.clip(tau * j_idx, -500, 500)) * hj_arr
            So = float(np.sum(ez[odd_m]))
            Se = float(np.sum(ez[even_m]))
            O_t = np.zeros(N_wrap)
            E_t = np.zeros(N_wrap)
            O_t[j_mod[odd_m]] = ez[odd_m] / So
            E_t[j_mod[even_m]] = ez[even_m] / Se
            c_tilt = float(np.fft.irfft((np.fft.rfft(O_t) ** m) * (np.fft.rfft(E_t) ** (n - m)), N_wrap)[s_mod])
            if c_tilt > 1e-13:
                log_num = math.log2(c_tilt) + m * math.log2(So) + (n - m) * math.log2(Se) - (tau * s) / math.log(2.0)
                val = log2_binom(n, m) + log_num - log_denom_zs
                node_m.append(float(m))
                node_corr.append(val - float(lb_act[pos]))

        if len(node_m) >= 4:
            vals = lb_act + natural_cubic_spline_eval(
                np.array(node_m), np.array(node_corr), m_act.astype(np.float64)
            )
            keep = (m_act >= node_m[0]) & (m_act <= node_m[-1]) & (vals > cutoff)
            log_pm[m_act[keep]] = vals[keep]
        else:
            for nm, nc in zip(node_m, node_corr):
                im = int(nm)
                log_pm[im] = log2_binom(n, im) + im * math.log2(p_tilde) + (n - im) * math.log2(1.0 - p_tilde) + nc

    probs_m = np.where(log_pm > cutoff, np.exp2(np.maximum(log_pm, -500)), 0.0)
    ms = np.arange(n + 1, dtype=np.float64)
    mean_m = float(np.sum(ms * probs_m))
    var_prod_m2 = float(np.sum(((ms - mean_m) ** 2) * probs_m))
    var_prod_m1 = n * p_tilde * (1.0 - p_tilde)

    log_pt12 = convolve_radial_fast(n, log_pm, log_pm, cutoff, symmetric=True)
    log_pe = np.full(n + 1, -math.inf)
    log_pe[we] = 0.0
    log_ptot = convolve_radial_fast(n, log_pt12, log_pe, cutoff)

    n1n2 = n1 * 128 * mult
    ell = n - n1n2
    log_ptrunc = np.full(n1n2 + 1, -math.inf)
    for W in np.where(log_ptot > cutoff)[0]:
        lW = log_ptot[W]
        lnW = log2_binom(n, W)
        rds = np.arange(max(0, W - n1n2), min(ell, W) + 1)
        us = W - rds
        vs = (
            lW
            + (LOG2_FACT[n1n2] - LOG2_FACT[us] - LOG2_FACT[n1n2 - us])
            + (LOG2_FACT[ell] - LOG2_FACT[rds] - LOG2_FACT[ell - rds])
            - lnW
        )
        cur = log_ptrunc[us]
        mx = np.maximum(cur, vs)
        log_ptrunc[us] = np.where(cur == -math.inf, vs, mx + np.log2(np.exp2(cur - mx) + np.exp2(vs - mx)))

    probs_u = np.where(log_ptrunc > cutoff, np.exp2(np.maximum(log_ptrunc, -500)), 0.0)
    us_flt = np.arange(n1n2 + 1, dtype=np.float64)
    mean_u = float(np.sum(us_flt * probs_u))
    var_u = float(np.sum(((us_flt - mean_u) ** 2) * probs_u))
    return var_prod_m1, var_prod_m2, mean_u, var_u, log_ptrunc


def hard_decision_m2_dfr(n1: int, t1: int, mult: int, log_ptrunc: np.ndarray, cutoff: float, quick: bool) -> float:
    n_rm = 128 * mult
    n1n2 = n1 * n_rm
    log_Aw = prop_6_1_4_Aw(mult)
    log_dfr_u = np.full(n1n2 + 1, -math.inf)
    N_f2 = 1 << (n1n2 + 1).bit_length()
    j_rm = np.arange(n_rm + 1)

    p0_grid = np.linspace(0.35, 0.53, 10 if quick else 19)
    for p0 in p0_grid:
        lp0 = math.log2(p0)
        lq0 = math.log2(1.0 - p0)
        tot_j = np.exp2(LOG2_FACT[n_rm] - LOG2_FACT[j_rm] - LOG2_FACT[n_rm - j_rm] + j_rm * lp0 + (n_rm - j_rm) * lq0)
        u_j = np.where(log_Aw > -math.inf, np.exp2(np.maximum(log_Aw + j_rm * lp0 + (n_rm - j_rm) * lq0, -800)), 0.0)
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

    both = (log_ptrunc > cutoff) & (log_dfr_u > -math.inf)
    return log2_sum_exp_np(log_ptrunc[both] + log_dfr_u[both])


def certified_gmd_m2_dfr(
    n1: int,
    k1: int,
    mult: int,
    pok_ub: np.ndarray,
    perr_ub: np.ndarray,
    log_ptrunc: np.ndarray,
    cutoff: float,
    quick: bool,
) -> tuple[float, float, float, float]:
    """Certified Model-2 Soft-Margin GMD-RS Upper Bound P_DFR <= P_Forney_fail + P_ML_disp:
      1. Evaluates Model-1 i.i.d. GMD-RS DFR at p* via uncoarsened order-statistic DP.
      2. Forms a rigorous Chernoff upper-bound envelope across all weights u = 0..n1*n2.
      3. Refines the active saddle neighborhood via 5-contour (3-contour in --quick)
         gauge-rescaled ldexp complex Cauchy contour integration over all 97 / 161
         uncoarsened margin buckets (112 Fourier modes, strict one-sided IEEE-754
         Cauchy upper-bound cushion).
      4. Adds the global concatenated Maximum-Likelihood displacement union bound
         over all 2^(8*k1) - 1 non-zero codewords of minimum weight d_min = (n1 - k1 + 1)*(64*m).
    """
    D = n1 - k1
    n_rm = 128 * mult
    n1n2 = n1 * n_rm
    B = pok_ub.shape[1]
    max_e = D // 2
    dead_e = max_e + 1
    S_set = set(range(0, D + 1, 2))

    succ_mask = np.zeros((n1 + 1, dead_e + 1), dtype=bool)
    for k in range(n1 + 1):
        s = n1 - k
        if s in S_set:
            for e in range(max_e + 1):
                if 2 * e + s <= D:
                    succ_mask[k, e] = True

    binom_mat = np.zeros((n1 + 1, n1 + 1), dtype=np.float64)
    for m in range(n1 + 1):
        for c in range(m + 1):
            binom_mat[m, c] = 2.0 ** log2_binom(m, c)

    ws = np.arange(n_rm + 1, dtype=np.float64)
    lbn_rm = LOG2_FACT[n_rm] - LOG2_FACT[np.arange(n_rm + 1)] - LOG2_FACT[n_rm - np.arange(n_rm + 1)]
    us_all = np.arange(n1n2 + 1)
    us_flt = us_all.astype(np.float64)
    lbn_tot = LOG2_FACT[n1n2] - LOG2_FACT[us_all] - LOG2_FACT[n1n2 - us_all]

    # Batched Chernoff envelope + conditional mean curve u_cond(p)
    p_grid = np.linspace(0.28, 0.54, 15 if quick else 21)
    bw_grid = np.exp2(
        lbn_rm[None, :]
        + np.log2(p_grid)[:, None] * ws[None, :]
        + np.log2(1.0 - p_grid)[:, None] * (n_rm - ws)[None, :]
    )
    y_true = bucket_dp_batch(n1, D, S_set, bw_grid @ pok_ub, bw_grid @ perr_ub)
    bker = (
        lbn_tot[None, :]
        + np.log2(p_grid)[:, None] * us_flt[None, :]
        + np.log2(1.0 - p_grid)[:, None] * (n1n2 - us_flt)[None, :]
    )
    out_hu = np.minimum(0.0, np.min(y_true[:, None] - bker, axis=0))

    # Batched finite-difference derivative for exact conditional peak placement
    eps = 1e-5
    p_pm = np.concatenate([p_grid - eps, p_grid + eps])
    bw_pm = np.exp2(
        lbn_rm[None, :]
        + np.log2(p_pm)[:, None] * ws[None, :]
        + np.log2(1.0 - p_pm)[:, None] * (n_rm - ws)[None, :]
    )
    y_pm = bucket_dp_batch(n1, D, S_set, bw_pm @ pok_ub, bw_pm @ perr_ub)
    dy_grid = (y_pm[len(p_grid) :] - y_pm[: len(p_grid)]) / (2.0 * eps)
    u_cond_arr = np.maximum.accumulate(n1n2 * p_grid + p_grid * (1.0 - p_grid) * math.log(2.0) * dy_grid)

    u_star = int(np.argmax(log_ptrunc + out_hu))
    sigma_u = math.sqrt(n1n2 * 0.24)
    u_targets = (
        [u_star - 2.2 * sigma_u, u_star, u_star + 2.2 * sigma_u]
        if quick
        else [
            u_star - 3.6 * sigma_u,
            u_star - 1.8 * sigma_u,
            float(u_star),
            u_star + 1.8 * sigma_u,
            u_star + 3.6 * sigma_u,
        ]
    )
    p0_contours = np.clip(np.interp(u_targets, u_cond_arr, p_grid), 0.28, 0.53)

    # Exact conditional centers for the chosen contours
    p0_pm = np.concatenate([p0_contours - eps, p0_contours + eps])
    bw0_pm = np.exp2(
        lbn_rm[None, :]
        + np.log2(p0_pm)[:, None] * ws[None, :]
        + np.log2(1.0 - p0_pm)[:, None] * (n_rm - ws)[None, :]
    )
    y0_pm = bucket_dp_batch(n1, D, S_set, bw0_pm @ pok_ub, bw0_pm @ perr_ub)
    dy0 = (y0_pm[len(p0_contours) :] - y0_pm[: len(p0_contours)]) / (2.0 * eps)
    u_centers = np.round(
        n1n2 * p0_contours + p0_contours * (1.0 - p0_contours) * math.log(2.0) * dy0
    ).astype(np.int64)

    M_fft = 2048
    n_modes = 112
    angles = 2.0 * np.pi * np.arange(n_modes, dtype=np.float64) / M_fft
    exp_w = np.exp(-1j * angles[:, None] * ws[None, :])
    ks_all = np.arange(n1 + 1)

    cauchy_hu = np.full(n1n2 + 1, -math.inf)
    covered = np.zeros(n1n2 + 1, dtype=bool)
    max_tail_ratio = 0.0

    for p0, uc in zip(p0_contours, u_centers):
        p0 = float(p0)
        uc = int(uc)
        lp0 = math.log2(p0)
        lq0 = math.log2(1.0 - p0)
        base_w = np.exp2(lbn_rm + ws * lp0 + (n_rm - ws) * lq0)
        F_ok = exp_w @ (base_w[:, None] * pok_ub)
        F_err = exp_w @ (base_w[:, None] * perr_ub)
        rok0 = np.real(F_ok[0])
        rerr0 = np.real(F_err[0])
        rtot0 = rok0 + rerr0
        R0 = np.cumsum(rtot0)

        dp = np.zeros((n_modes, n1 + 1, dead_e + 1), dtype=np.complex128)
        new_dp = np.zeros_like(dp)
        prev_buf = np.empty_like(dp)
        nxt_buf = np.empty_like(dp)
        dp[:, 0, 0] = 1.0 + 0.0j
        dp_exp = 0.0

        for b in range(B - 1, -1, -1):
            rb = float(R0[b])
            tb0 = float(rtot0[b])
            if rb <= 0.0 or tb0 <= 0.0:
                continue
            pb0 = min(1.0, tb0 / rb)
            q_rem = max(0.0, 1.0 - pb0)
            q_pow = q_rem ** ks_all
            inv_rb = 1.0 / rb
            ok_n = (F_ok[:, b] * inv_rb)[:, None, None]
            err_n = (F_err[:, b] * inv_rb)[:, None, None]
            tot_n = ok_n[:, :, 0] + err_n[:, :, 0]

            row_max0 = np.max(np.real(dp[0]), axis=1)
            act_k = np.where(row_max0 > float(np.max(row_max0)) * 1e-18)[0]
            k_lo = int(act_k[0])
            k_hi = int(act_k[-1])

            new_dp.fill(0.0)
            new_dp[:, k_lo : k_hi + 1, :] = (
                dp[:, k_lo : k_hi + 1, :] * q_pow[n1 - ks_all[k_lo : k_hi + 1]][None, :, None]
            )
            if pb0 * (n1 - k_lo) >= 1e-18 and min(k_hi, n1 - 1) >= k_lo:
                prev = dp[:, k_lo : min(k_hi, n1 - 1) + 1, :]
                for c in range(1, n1 - k_lo + 1):
                    cur_hi = min(k_hi, n1 - c)
                    if cur_hi < k_lo:
                        break
                    m_len = cur_hi - k_lo + 1
                    prev_s = prev[:, :m_len, :]
                    m_rems = n1 - ks_all[k_lo : cur_hi + 1]
                    coef_vec = binom_mat[m_rems, c] * q_pow[m_rems - c]
                    nxt = nxt_buf[:, :m_len, :]
                    nxt[:, :, dead_e] = prev_s[:, :, dead_e] * tot_n + prev_s[:, :, max_e] * err_n[:, :, 0]
                    nxt[:, :, :dead_e] = prev_s[:, :, :dead_e] * ok_n
                    nxt[:, :, 1:dead_e] += prev_s[:, :, :max_e] * err_n
                    nxt[:, succ_mask[k_lo + c : cur_hi + c + 1]] = 0.0
                    c0_max = float(np.max(np.real(nxt[0]) * coef_vec[:, None]))
                    new_dp[:, k_lo + c : cur_hi + c + 1, :] += nxt * coef_vec[None, :, None]
                    if c0_max < 1e-17 * float(np.max(np.real(new_dp[0]))) and c > (n1 - k_lo) * pb0 + 2:
                        break
                    np.copyto(prev_buf[:, :m_len, :], nxt)
                    prev = prev_buf[:, :m_len, :]

            sh = math.frexp(float(np.max(np.real(new_dp[0]))))[1]
            np.multiply(new_dp, 2.0 ** (-sh), out=dp)
            dp_exp += sh

        G_modes = np.sum(dp[:, n1, :], axis=1)
        g0_abs = max(float(abs(G_modes[0])), 1e-300)
        g_last = float(abs(G_modes[-1]))
        g_prev = max(float(abs(G_modes[-9])), 1e-300)
        r_tail = min(0.99, (g_last / g_prev) ** 0.125) if g_last < g_prev else 0.99
        eps_ub = (2.0 * g_last / (1.0 - r_tail)) + (1e-14 * g0_abs)
        max_tail_ratio = max(max_tail_ratio, g_last / g0_abs)
        G_full = np.zeros(M_fft // 2 + 1, dtype=np.complex128)
        G_full[:n_modes] = G_modes
        probs_wrap = np.fft.irfft(G_full, M_fft)
        pk = float(np.max(probs_wrap))
        u_win = np.arange(max(0, uc - 700), min(n1n2, uc + 700) + 1)
        vals = probs_wrap[u_win % M_fft]
        good = vals > (pk * 1e-7)
        if np.any(good):
            ug = u_win[good]
            cand = np.minimum(
                0.0,
                np.log2(vals[good] + eps_ub) + dp_exp - (lbn_tot[ug] + ug * lp0 + (n1n2 - ug) * lq0),
            )
            cauchy_hu[ug] = np.where(covered[ug], np.maximum(cauchy_hu[ug], cand), cand)
            covered[ug] = True

    assert max_tail_ratio < 1e-14, f"Fourier mode truncation residual too large: {max_tail_ratio:.2e}"
    out_hu[covered] = np.minimum(out_hu[covered], cauchy_hu[covered])

    act = np.where(log_ptrunc > cutoff)[0]
    l_forney = log2_sum_exp_np(log_ptrunc[act] + out_hu[act])

    # Global concatenated ML displacement union bound over all 2^(8*k1) - 1 non-zero codewords
    d_min = (n1 - k1 + 1) * (64 * mult)
    half_d = (d_min + 1) // 2
    ml_terms = []
    for u in act[act >= half_d]:
        ks = np.arange(half_d, min(int(u), d_min) + 1)
        lh = (
            LOG2_FACT[d_min] - LOG2_FACT[ks] - LOG2_FACT[d_min - ks]
            + LOG2_FACT[n1n2 - d_min] - LOG2_FACT[u - ks] - LOG2_FACT[n1n2 - d_min - (u - ks)]
            - lbn_tot[u]
        )
        ml_terms.append(log_ptrunc[u] + log2_sum_exp_np(lh))
    l_ml = 8.0 * k1 + log2_sum_exp_np(np.array(ml_terms))
    l_cert = log2_add(l_forney, l_ml)
    return l_forney, l_ml, l_cert, max_tail_ratio


# ==============================================================================
# Section 3: Pure-Python Reference Soft-Margin GMD-RS Coset-Equivariance Verifier
# ==============================================================================

def _build_gf256_tables() -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    mul_tab = np.zeros((256, 256), dtype=np.uint8)
    for a in range(256):
        for b in range(256):
            aa, bb, p = a, b, 0
            for _ in range(8):
                if bb & 1:
                    p ^= aa
                hi = aa & 0x80
                aa = (aa << 1) & 0xFF
                if hi:
                    aa ^= 0x1B
                bb >>= 1
            mul_tab[a, b] = p
    inv_tab = np.zeros(256, dtype=np.uint8)
    for a in range(1, 256):
        for b in range(1, 256):
            if mul_tab[a, b] == 1:
                inv_tab[a] = b
                break
    alpha_pow = np.zeros(256, dtype=np.uint8)
    cur = 1
    for i in range(256):
        alpha_pow[i] = cur
        cur = int(mul_tab[cur, 0x03])
    return mul_tab, inv_tab, alpha_pow


GF_MUL, GF_INV, ALPHA_POW = _build_gf256_tables()

RM17_CW = np.zeros((256, 128), dtype=np.uint8)
for _b in range(256):
    _b7 = (_b >> 7) & 1
    _idx = _b & 0x7F
    for _j in range(128):
        RM17_CW[_b, _j] = _b7 ^ (bin(_idx & _j).count("1") & 1)


def ref_fht128_decode_block(bits_m_128: np.ndarray) -> tuple[int, int]:
    """Exact OHQC branchless syndrome-tie-broken FHT-128 + Top-2 soft margin."""
    m_dup = bits_m_128.shape[0]
    b0 = bits_m_128[0]
    y0 = int(b0[0])
    p = (
        1
        | (int(b0[1]) << 1)
        | (int(b0[2]) << 2)
        | (int(b0[4]) << 3)
        | (int(b0[8]) << 4)
        | (int(b0[16]) << 5)
        | (int(b0[32]) << 6)
        | (int(b0[64]) << 7)
    )
    tie_mask = p ^ (0xFF if y0 else 0x00)
    h = np.sum(1 - 2 * bits_m_128.astype(np.int32), axis=0)
    step = 1
    while step <= 64:
        for i in range(0, 128, 2 * step):
            u = h[i : i + step].copy()
            v = h[i + step : i + 2 * step].copy()
            h[i : i + step] = u + v
            h[i + step : i + 2 * step] = u - v
        step <<= 1

    best1 = 0
    best2 = 0
    for u in range(128):
        val = int(h[u])
        av = -val if val < 0 else val
        neg_bit = 1 if (val - y0) < 0 else 0
        score = ((av << 8) | ((0x7F ^ u) << 1) | neg_bit) ^ tie_mask
        if score > best1:
            best2 = best1
            best1 = score
        elif score > best2:
            best2 = score
    raw_win = best1 ^ tie_mask
    rx = ((~raw_win >> 1) & 0x7F) | ((raw_win & 1) << 7)
    margin = (best1 >> 8) - (best2 >> 8)
    return rx, margin


def ref_rs_gen(two_d: int) -> np.ndarray:
    g = np.zeros(two_d + 1, dtype=np.uint8)
    g[0] = 1
    for j in range(1, two_d + 1):
        root = int(ALPHA_POW[j])
        for i in range(j, 0, -1):
            g[i] = g[i - 1] ^ GF_MUL[g[i], root]
        g[0] = GF_MUL[g[0], root]
    return g


def ref_rs_encode(msg: np.ndarray, n1: int, k1: int, gen: np.ndarray) -> np.ndarray:
    red = n1 - k1
    cw = np.zeros(n1, dtype=np.uint8)
    for i in range(k1):
        gate = int(msg[k1 - 1 - i] ^ cw[red - 1])
        for j in range(red - 1, 0, -1):
            cw[j] = cw[j - 1] ^ GF_MUL[gate, gen[j]]
        cw[0] = GF_MUL[gate, gen[0]]
    cw[red:] = msg
    return cw


def ref_concat_encode(msg: np.ndarray, n1: int, k1: int, m_dup: int, gen: np.ndarray) -> np.ndarray:
    cw = ref_rs_encode(msg, n1, k1, gen)
    blocks = RM17_CW[cw]  # (n1, 128)
    return np.repeat(blocks[:, None, :], m_dup, axis=1)  # (n1, m_dup, 128)


def ref_gmd_rs_decode(w_bits: np.ndarray, n1: int, k1: int, m_dup: int, gen: np.ndarray) -> tuple[int, np.ndarray]:
    """Reference constant-time-equivalent Soft-Margin GMD-RS concatenated decoder."""
    two_d = n1 - k1
    rx = np.zeros(n1, dtype=np.uint8)
    margins = np.zeros(n1, dtype=np.uint16)
    for u in range(n1):
        b_dec, mu = ref_fht128_decode_block(w_bits[u])
        rx[u] = b_dec
        margins[u] = mu

    order = [
        (int(margins[u]) << 16) | (u << 8) | int(ALPHA_POW[u])
        for u in range(n1)
    ]
    order.sort()

    syn = np.zeros(two_d, dtype=np.uint8)
    for j in range(two_d):
        aj = int(ALPHA_POW[j + 1])
        acc = 0
        for u in range(n1 - 1, -1, -1):
            acc = int(GF_MUL[acc, aj]) ^ int(rx[u])
        syn[j] = acc

    gamma = np.zeros(two_d + 1, dtype=np.uint8)
    gamma[0] = 1
    best_dist = 0xFFFFFFFF
    best_msg = np.zeros(k1, dtype=np.uint8)
    any_ok = 0

    for s in range(0, two_d + 1, 2):
        if s >= 2:
            for x_root in (order[s - 2] & 0xFF, order[s - 1] & 0xFF):
                for i in range(s, 0, -1):
                    gamma[i] ^= GF_MUL[gamma[i - 1], x_root]

        xi = np.zeros(two_d, dtype=np.uint8)
        for j in range(two_d):
            acc = 0
            for t in range(min(s, j) + 1):
                acc ^= int(GF_MUL[gamma[t], syn[j - t]])
            xi[j] = acc

        rem = two_d - s
        c_poly = np.zeros(two_d + 1, dtype=np.uint8)
        b_poly = np.zeros(two_d + 1, dtype=np.uint8)
        c_poly[0] = 1
        b_poly[0] = 1
        l_err = 0
        b_val = 1
        for n_step in range(rem):
            d = int(xi[s + n_step])
            for i in range(1, l_err + 1):
                d ^= int(GF_MUL[c_poly[i], xi[s + n_step - i]])
            t_poly = c_poly.copy()
            coef = int(GF_MUL[d, GF_INV[b_val]])
            b_poly[1 : two_d + 1] = b_poly[0:two_d]
            b_poly[0] = 0
            if d != 0:
                for i in range(two_d + 1):
                    c_poly[i] ^= GF_MUL[coef, b_poly[i]]
                if 2 * l_err <= n_step:
                    b_poly = t_poly
                    l_err = n_step + 1 - l_err
                    b_val = d

        psi = np.zeros(two_d + 1, dtype=np.uint8)
        for i in range(s + 1):
            for j in range(rem + 1):
                if i + j <= two_d:
                    psi[i + j] ^= GF_MUL[gamma[i], c_poly[j]]

        total_deg = s + l_err
        omega = np.zeros(two_d, dtype=np.uint8)
        for j in range(min(two_d, total_deg)):
            acc = 0
            for t in range(j + 1):
                acc ^= int(GF_MUL[psi[t], syn[j - t]])
            omega[j] = acc

        corr = rx.copy()
        roots_found = 0
        den_zero = False
        for u in range(n1):
            x_inv = int(ALPHA_POW[(255 - u) % 255])
            ev_c = 0
            for i in range(two_d, -1, -1):
                ev_c = int(GF_MUL[ev_c, x_inv]) ^ int(psi[i])
            is_root = ev_c == 0
            if is_root:
                roots_found += 1
            num = 0
            for j in range(two_d - 1, -1, -1):
                num = int(GF_MUL[num, x_inv]) ^ int(omega[j])
            x_inv2 = int(GF_MUL[x_inv, x_inv])
            den = 0
            xp = 1
            for i in range(1, two_d, 2):
                den ^= int(GF_MUL[psi[i], xp])
                xp = int(GF_MUL[xp, x_inv2])
            if is_root and den == 0:
                den_zero = True
            if is_root and den != 0:
                corr[u] ^= GF_MUL[num, GF_INV[den]]

        syn_re = 0
        for j in range(two_d):
            aj = int(ALPHA_POW[j + 1])
            acc = 0
            for u in range(n1 - 1, -1, -1):
                acc = int(GF_MUL[acc, aj]) ^ int(corr[u])
            syn_re |= acc

        trial_ok = (2 * l_err <= rem) and (roots_found == total_deg) and (not den_zero) and (syn_re == 0)
        if trial_ok:
            mp_cand = corr[n1 - k1 :].copy()
            enc_cand = ref_concat_encode(mp_cand, n1, k1, m_dup, gen)
            dist = int(np.sum(w_bits ^ enc_cand))
            if dist < best_dist:
                best_dist = dist
                best_msg = mp_cand
            any_ok = 1

    return any_ok, best_msg


def verify_coset_equivariance(quick: bool) -> None:
    rng = np.random.default_rng(0x4F485143474D4432)

    # 1. Exhaustive 256-codeword inner block equivariance on forced 2-way ties (margin == 0)
    #    and adversarial high-noise blocks across m_dup in {3, 5}
    inner_checks = 0
    for m_dup in (3, 5):
        patterns = []
        for delta in (0x01, 0x17, 0x3C, 0x7F):
            diff_pos = np.where(RM17_CW[0] ^ RM17_CW[delta])[0]
            e_blk = np.zeros((m_dup, 128), dtype=np.uint8)
            half_bits = len(diff_pos) * m_dup // 2
            flat_choices = [(rep, int(pos)) for rep in range(m_dup) for pos in diff_pos]
            sel = rng.choice(len(flat_choices), size=half_bits, replace=False)
            for idx in sel:
                rep, pos = flat_choices[idx]
                e_blk[rep, pos] = 1
            patterns.append((e_blk, True))
        for _ in range(4 if quick else 8):
            patterns.append(((rng.random((m_dup, 128)) < 0.43).astype(np.uint8), False))

        for e_blk, force_zero_margin in patterns:
            rx0, mu0 = ref_fht128_decode_block(e_blk)
            if force_zero_margin:
                assert mu0 == 0, f"expected margin == 0 on forced 2-way tie, got {mu0}"
            for sym in range(256):
                cw_blk = np.repeat(RM17_CW[sym][None, :], m_dup, axis=0)
                rx_s, mu_s = ref_fht128_decode_block(cw_blk ^ e_blk)
                assert (rx_s ^ rx0) == sym and mu_s == mu0
                inner_checks += 1

    # 2. Full concatenated Soft-Margin GMD-RS coset equivariance + rescue beyond hard radius
    gmd_trials = 6 if quick else 16
    for name, n1, k1, m_dup, rescue_errs in (
        ("OHQC-1", 46, 16, 3, 22),
        ("OHQC-3", 56, 24, 5, 24),
        ("OHQC-5", 90, 32, 5, 42),
    ):
        two_d = n1 - k1
        t_hard = two_d // 2
        gen = ref_rs_gen(two_d)
        rescued = 0
        equiv_ok = 0

        for t in range(gmd_trials):
            msg = rng.integers(0, 256, size=k1, dtype=np.uint8)
            cw_bits = ref_concat_encode(msg, n1, k1, m_dup, gen)

            if t < gmd_trials // 2:
                # Beyond-hard-radius rescue regime: corrupt rescue_errs > t_hard blocks
                # near a 2-way tie (low margin <= 8) while keeping remaining n1 - rescue_errs
                # blocks clean with high margin (> 80)
                e_bits = (rng.random((n1, m_dup, 128)) < 0.14).astype(np.uint8)
                bad_blocks = rng.choice(n1, size=rescue_errs, replace=False)
                for blk in bad_blocks:
                    partner = int(rng.integers(1, 128))
                    diff_pos = np.where(RM17_CW[0] ^ RM17_CW[partner])[0]
                    e_blk = np.zeros((m_dup, 128), dtype=np.uint8)
                    flat_c = [(rep, int(pos)) for rep in range(m_dup) for pos in diff_pos]
                    # Corrupt just past half distance so block flips with tiny margin
                    n_flip = len(flat_c) // 2 + 2
                    for idx in rng.choice(len(flat_c), size=n_flip, replace=False):
                        rep, pos = flat_c[idx]
                        e_blk[rep, pos] = 1
                    e_bits[blk] = e_blk
            else:
                # Adversarial high-BER regime beyond unique decoding radius (tests exact
                # coset equivariance even on failure / multiple competing trials)
                ber = 0.365 if t % 2 == 0 else 0.445
                e_bits = (rng.random((n1, m_dup, 128)) < ber).astype(np.uint8)

            ok_m, dec_m = ref_gmd_rs_decode(cw_bits ^ e_bits, n1, k1, m_dup, gen)
            ok_0, dec_0 = ref_gmd_rs_decode(e_bits, n1, k1, m_dup, gen)
            assert ok_m == ok_0, f"{name} trial {t}: ok mismatch {ok_m} vs {ok_0}"
            if ok_m == 1:
                assert np.array_equal(dec_m ^ dec_0, msg), f"{name} trial {t}: coset equivariance mismatch"
            equiv_ok += 1
            if t < gmd_trials // 2:
                assert ok_m == 1 and np.array_equal(dec_m, msg), f"{name} failed beyond-hard rescue"
                rescued += 1

        print(
            f"  {name} (RS[{n1},{k1},{two_d + 1}], t_hard={t_hard}, {two_d // 2 + 1} even GMD trials): "
            f"beyond-hard {rescue_errs}-err rescue = {rescued}/{gmd_trials // 2}, "
            f"coset equivariance = {equiv_ok}/{gmd_trials} (PASS)"
        )
    print(
        f"  Inner Dup_m-RM(1,7) exhaustive 256-codeword (rx, margin) equivariance checks: "
        f"{inner_checks}/{inner_checks} (including forced margin==0 ties: PASS)"
    )


def main() -> None:
    quick = "--quick" in sys.argv[1:] or "quick" in sys.argv[1:]

    pmf_cache = {}
    for mult in (3, 5):
        pmf_cache[mult] = single_block_margin_ub(mult)

    ohqc_params = [
        ("OHQC-1", 17669, 73, 76, 76, 46, 16, 15, 3, -128.0, -138.52, -256.94, -330.0),
        ("OHQC-3", 35851, 109, 116, 116, 56, 24, 16, 5, -192.0, -204.57, -293.12, -350.0),
        ("OHQC-5", 57637, 141, 152, 152, 90, 32, 29, 5, -256.0, -263.31, -485.76, -405.0),
    ]

    v51_baselines = [
        ("HQC-1 v5.1", 17669, 67, 76, 76, 46, 16, 15, 3, -127.91, -245.0),
        ("HQC-3 v5.1", 35851, 101, 114, 114, 56, 24, 16, 5, -196.39, -270.0),
        ("HQC-5 v5.1", 57637, 132, 150, 150, 90, 32, 29, 5, -256.91, -315.0),
    ]

    print("=== 1. Inner Dup_m-RM(1, 7) Decoder Bound, Lemma 6.2 Tie-Breaking & Strassen Soft-Margin PMFs ===")
    print("Profile      (w/wr,we)       p* Exact   [n2, 8, d_i]   Buckets   Prop 6.1.4 pi   Tie-Omitted Ctrl   M1 BM-RS    M1 GMD-RS")
    print("----------   -------------   --------   ------------   -------   -------------   ----------------   ---------   ---------")

    m1_cache = {}
    for name, n, w, wr, we, n1, k1, t1, mult, _, _, _, _ in ohqc_params:
        _, _, p_star = exact_ber(n, w, wr, we)
        mean_m1, var_m1, lpi_m1, ldfr_hd_m1 = model1_stats_and_dfr(n1, t1, mult, p_star)
        lps_omit, _ = strict_tie_omitted_control(n1, t1, mult, p_star)
        _, pok_ub, perr_ub = pmf_cache[mult]
        n_rm = 128 * mult
        ws = np.arange(n_rm + 1, dtype=np.float64)
        lbn_rm = LOG2_FACT[n_rm] - LOG2_FACT[np.arange(n_rm + 1)] - LOG2_FACT[n_rm - np.arange(n_rm + 1)]
        bw = np.exp2(lbn_rm + ws * math.log2(p_star) + (n_rm - ws) * math.log2(1.0 - p_star))[None, :]
        ldfr_gmd_m1 = float(
            bucket_dp_batch(n1, n1 - k1, set(range(0, n1 - k1 + 1, 2)), bw @ pok_ub, bw @ perr_ub)[0]
        )
        m1_cache[name] = (p_star, mean_m1, var_m1, lpi_m1, ldfr_hd_m1, ldfr_gmd_m1)
        rm_desc = f"[{n_rm}, 8, {64 * mult}]"
        w_desc = f"({w}/{wr},{we})"
        print(
            f"{name:10s}   {w_desc:13s}   {p_star:.6f}   {rm_desc:12s}     {pok_ub.shape[1]:3d}     "
            f"2^{lpi_m1:7.2f}       2^{lps_omit:7.2f}          2^{ldfr_hd_m1:7.2f}   2^{ldfr_gmd_m1:7.2f}"
        )

    print("\n=== 2. Model 2 Correlated Error Variance & Certified Soft-Margin GMD-RS vs BM-RS DFR Bounds ===")
    print("Profile      Var(x*r2) M1->M2    Trunc Var (M1->M2)    M2 BM-RS    GMD Forney UB   ML Disp UB    Certified DFR   Target")
    print("----------   -----------------   -------------------   ---------   -------------   -----------   -------------   ------")

    for name, n, w, wr, we, n1, k1, t1, mult, ref_hd, cut in v51_baselines:
        _, _, p_star = exact_ber(n, w, wr, we)
        _, var_m1, _, _ = model1_stats_and_dfr(n1, t1, mult, p_star)
        vp_m1, vp_m2, _, var_m2, lp_tr = compute_model2_ptrunc(n, w, wr, we, n1, mult, cutoff=cut)
        ldfr_hd_m2 = hard_decision_m2_dfr(n1, t1, mult, lp_tr, cutoff=cut, quick=quick)
        assert abs(ldfr_hd_m2 - ref_hd) < 0.15, f"{name} BM-RS M2 {ldfr_hd_m2:.2f} != {ref_hd:.2f}"
        print(
            f"{name:10s}   {vp_m1:6.1f} -> {vp_m2:6.1f}   {var_m1:7.1f} -> {var_m2:7.1f}   "
            f"2^{ldfr_hd_m2:7.2f}   (hard-decision FIPS 207 v5.1 baseline)"
        )

    for name, n, w, wr, we, n1, k1, t1, mult, ceiling, ref_gmd, ref_ml, cut_ml in ohqc_params:
        _, _, var_m1, _, _, _ = m1_cache[name]
        vp_m1, vp_m2, _, var_m2, lp_tr = compute_model2_ptrunc(n, w, wr, we, n1, mult, cutoff=cut_ml)
        ldfr_hd_m2 = hard_decision_m2_dfr(n1, t1, mult, lp_tr, cutoff=cut_ml, quick=quick)
        _, pok_ub, perr_ub = pmf_cache[mult]
        l_forney, l_ml, l_cert, _ = certified_gmd_m2_dfr(
            n1, k1, mult, pok_ub, perr_ub, lp_tr, cutoff=cut_ml, quick=quick
        )

        assert l_cert < ceiling, f"{name} Certified Model 2 DFR 2^{l_cert:.2f} failed ceiling 2^{ceiling}"
        assert abs(l_cert - ref_gmd) < 0.25, f"{name} Certified DFR {l_cert:.2f} drifted from {ref_gmd:.2f}"
        assert abs(l_ml - ref_ml) < 0.25, f"{name} ML union bound {l_ml:.2f} drifted from {ref_ml:.2f}"

        lf_ub = math.ceil(l_forney * 100.0) / 100.0
        lm_ub = math.ceil(l_ml * 100.0) / 100.0
        lc_ub = math.ceil(l_cert * 100.0) / 100.0
        print(
            f"{name:10s}   {vp_m1:6.1f} -> {vp_m2:6.1f}   {var_m1:7.1f} -> {var_m2:7.1f}   "
            f"2^{ldfr_hd_m2:7.2f}   2^{lf_ub:8.2f}      2^{lm_ub:8.2f}    2^{lc_ub:8.2f}      < 2^{int(ceiling)} (PASS)"
        )

    print("\n=== 3. Machine-Verified Inner Top-2 Margin & Full Soft-Margin GMD-RS Coset Equivariance ===")
    verify_coset_equivariance(quick)

    print("\nALL CERTIFIED SOFT-MARGIN GMD-RS MODEL 2 DFR AND COSET-EQUIVARIANCE INVARIANTS VERIFIED.")


if __name__ == "__main__":
    main()
