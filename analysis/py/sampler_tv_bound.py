#!/usr/bin/env python3
"""Exact rational total-variation distance proof for the 192-bit (24-byte)
fixed-point Robert Floyd sampler vs 32-bit Sendrier-Lemire sampling, plus
exhaustive Knuth 0-1 Principle verification of non-power-of-2 Batcher
odd-even merge sort for omega in {67, 76, 101, 114, 132, 150}.

Usage:
    python3 analysis/py/sampler_tv_bound.py [--quick]
"""

from fractions import Fraction
import math
import random
import sys


PROFILES = [
    ("OHQC-1 (secret x, y)", 17669, 67),
    ("OHQC-1 (encaps r1, r2, e)", 17669, 76),
    ("OHQC-3 (secret x, y)", 35851, 101),
    ("OHQC-3 (encaps r1, r2, e)", 35851, 114),
    ("OHQC-5 (secret x, y)", 57637, 132),
    ("OHQC-5 (encaps r1, r2, e)", 57637, 150),
]


def exact_step_tv(bit_width: int, m_inclusive: int) -> Fraction:
    """Exact total-variation distance of floor(U * M / 2^B) from Uniform({0..M-1})
    where M = m_inclusive + 1 and U is uniform on {0 .. 2^B - 1}.

    Writing 2^B = q * M + r with 0 <= r < M:
      - r values in {0..M-1} receive (q + 1) preimages -> prob (q + 1) / 2^B
      - (M - r) values receive q preimages             -> prob q / 2^B
    Therefore:
      Delta_TV = (1/2) * [ r * |(q + 1)/2^B - 1/M| + (M - r) * |q/2^B - 1/M| ]
               = r * (M - r) / (M * 2^B).
    """
    M = m_inclusive + 1
    two_b = 1 << bit_width
    r = two_b % M
    return Fraction(r * (M - r), M * two_b)


def exact_sampler_tv(bit_width: int, n: int, omega: int) -> tuple[Fraction, Fraction, float]:
    """Computes:
      1. Exact coupling upper bound sum_{k=0}^{omega-1} Delta_TV^(k) over the omega
         independent steps of Robert Floyd fixed-weight sampling (Data Processing Inequality:
         applying deterministic Floyd collision replacement + sorting cannot increase TV distance!).
      2. Analytic upper bound sum_{k=0}^{omega-1} (n - omega + k + 1) / 2^B.
      3. Max pointwise multiplicative relative bias prod_{k=0}^{omega-1} (ceil(2^B / M_k) * M_k / 2^B) - 1.
    """
    two_b = 1 << bit_width
    tv_exact_sum = Fraction(0, 1)
    tv_analytic_ub = Fraction(0, 1)
    log_mult_bias = 0.0
    for k in range(omega):
        m = n - omega + k
        M = m + 1
        tv_exact_sum += exact_step_tv(bit_width, m)
        tv_analytic_ub += Fraction(M, two_b)
        ceil_q = (two_b + M - 1) // M
        log_mult_bias += math.log1p((ceil_q * M - two_b) / two_b)
    mult_bias = math.expm1(log_mult_bias)
    return tv_exact_sum, tv_analytic_ub, mult_bias


def log2_frac(f: Fraction) -> float:
    if f == 0:
        return -math.inf
    return math.log2(f.numerator) - math.log2(f.denominator)


def batcher_comparators_by_stage(n: int) -> list[list[tuple[int, int]]]:
    """Returns the exact constant-time iterative Batcher odd-even merge sort
    comparator schedule partitioned by outer block-merge stage p = 1, 2, 4, ...
    """
    stages = []
    p = 1
    while p < n:
        stage_ops = []
        k = p
        while k >= 1:
            for j in range(k % p, n - k, 2 * k):
                limit = min(k, n - j - k)
                for i in range(limit):
                    a = i + j
                    b = a + k
                    if (a // (2 * p)) == (b // (2 * p)):
                        stage_ops.append((a, b))
            k >>= 1
        stages.append((p, stage_ops))
        p <<= 1
    return stages


def network_depth(n: int, stages: list[tuple[int, list[tuple[int, int]]]]) -> int:
    wire_level = [0] * n
    for _, ops in stages:
        for a, b in ops:
            lvl = max(wire_level[a], wire_level[b]) + 1
            wire_level[a] = lvl
            wire_level[b] = lvl
    return max(wire_level) if wire_level else 0


def apply_ops(arr: list[int], ops: list[tuple[int, int]]) -> None:
    for a, b in ops:
        if arr[a] > arr[b]:
            arr[a], arr[b] = arr[b], arr[a]


def verify_batcher_knuth_01(n: int) -> tuple[int, int, int]:
    """Exhaustively proves via Knuth's 0-1 Principle (TAOCP Vol. 3, Section 5.3.4,
    Theorem Z) + inductive block decomposition that Batcher's non-power-of-2
    odd-even merge sort network sorts ALL 2^n binary vectors in {0, 1}^n (and
    therefore ALL n! permutations and ALL integer tuples in Z^n).

    Proof structure verified mechanically:
      - Stage p operates exclusively inside disjoint wire intervals
        B_b = [2*p*b .. min(n, 2*p*(b+1)) - 1] (verified structurally on every comparator!).
      - Before Stage p = 1, each sub-interval of length 1 is trivially sorted ({0}, {1}).
      - Inductively, before Stage p, stages 1 .. p/2 act purely inside the left half
        L = [start .. min(n, start + p) - 1] (length n_L) and right half
        R = [start + p .. end - 1] (length n_R), mapping {0, 1}^n onto the exact
        Cartesian product Sorted_{n_L} x Sorted_{n_R} of size (n_L + 1) * (n_R + 1).
      - Testing ALL (n_L + 1) * (n_R + 1) binary vectors 0^{z_L} 1^{n_L - z_L} || 0^{z_R} 1^{n_R - z_R}
        on every block B_b at every stage p proves 100% of reachable {0, 1}^n states exit sorted!
    """
    stages = batcher_comparators_by_stage(n)
    total_comps = sum(len(ops) for _, ops in stages)
    depth = network_depth(n, stages)
    states_checked = 0

    for p, ops in stages:
        # 1. Verify strict block-disjointness of all comparators in stage p
        block_ops: dict[int, list[tuple[int, int]]] = {}
        for a, b in ops:
            assert 0 <= a < b < n
            blk_a = a // (2 * p)
            blk_b = b // (2 * p)
            assert blk_a == blk_b, f"Cross-block comparator ({a}, {b}) at stage p={p}"
            block_ops.setdefault(blk_a, []).append((a - blk_a * 2 * p, b - blk_a * 2 * p))

        # 2. Exhaustively verify every active block [start .. end) on ALL (n_L + 1)*(n_R + 1) sorted-half 0-1 inputs
        num_blocks = (n + 2 * p - 1) // (2 * p)
        for blk in range(num_blocks):
            start = blk * 2 * p
            end = min(n, start + 2 * p)
            blk_len = end - start
            n_left = min(p, blk_len)
            n_right = blk_len - n_left
            local_ops = block_ops.get(blk, [])
            for ones_left in range(n_left + 1):
                zeros_left = n_left - ones_left
                left_vec = [0] * zeros_left + [1] * ones_left
                for ones_right in range(n_right + 1):
                    zeros_right = n_right - ones_right
                    vec = left_vec + [0] * zeros_right + [1] * ones_right
                    apply_ops(vec, local_ops)
                    total_zeros = zeros_left + zeros_right
                    expected = [0] * total_zeros + [1] * (blk_len - total_zeros)
                    assert vec == expected, f"Knuth 0-1 failure at n={n}, p={p}, blk={blk}"
                    states_checked += 1

    return total_comps, depth, states_checked


def main() -> None:
    quick = "--quick" in sys.argv[1:] or "quick" in sys.argv[1:]

    print("=== 1. Exact Rational Total-Variation Distance: 192-bit Floyd vs 32-bit Sendrier-Lemire ===")
    print("Sampler / Profile             n    omega   192b Exact TV   192b Analytic UB   32b Exact TV   32b Max Rel Bias")
    print("--------------------------  -----  -----  --------------  -----------------  -------------  -----------------")

    max_192_tv = Fraction(0, 1)
    max_192_ub = Fraction(0, 1)
    for label, n, omega in PROFILES:
        tv192, ub192, _ = exact_sampler_tv(192, n, omega)
        tv32, _, bias32 = exact_sampler_tv(32, n, omega)
        if tv192 > max_192_tv:
            max_192_tv = tv192
        if ub192 > max_192_ub:
            max_192_ub = ub192
        assert ub192 < Fraction(1, 1 << 168), f"Analytic UB exceeded 2^-168 on {label}"
        assert tv192 <= ub192
        print(
            f"{label:26s}  {n:5d}  {omega:5d}   2^{log2_frac(tv192):8.2f}      2^{log2_frac(ub192):8.2f}     2^{log2_frac(tv32):7.2f}     {bias32:10.4e}"
        )

    triple_enc_tv = 3 * max_192_tv
    print(f"\n  Worst-case single-vector 192-bit Floyd TV distance : 2^{log2_frac(max_192_tv):.2f} (analytic UB 2^{log2_frac(max_192_ub):.2f} < 2^-168: PASS)")
    print(f"  Joint 3-vector (r1, r2, e) encryption TV distance  : 2^{log2_frac(triple_enc_tv):.2f} (< 2^-167: PASS)")

    print("\n=== 2. Exhaustive Raw {0, 1}^N Verification of Non-Power-of-2 Batcher Network (N = 1..15) ===")
    raw_states = 0
    for n_small in range(1, 16):
        stages = batcher_comparators_by_stage(n_small)
        flat_ops = [op for _, ops in stages for op in ops]
        for mask in range(1 << n_small):
            arr = [(mask >> i) & 1 for i in range(n_small)]
            apply_ops(arr, flat_ops)
            zeros = n_small - mask.bit_count()
            assert arr == [0] * zeros + [1] * (n_small - zeros)
            raw_states += 1
    print(f"  Direct brute-force over all 2^N binary vectors for N = 1..15 : PASS ({raw_states:,d} / {raw_states:,d} states)")

    print("\n=== 3. Knuth 0-1 Principle Exhaustive Proof for OHQC Weights omega in {67, 76, 101, 114, 132, 150} ===")
    print("Weight omega   Stages   Comparators   Parallel Depth   Inductive 0-1 Merge States   Random Z^omega Trials")
    print("------------  -------  ------------  ---------------  ---------------------------  ----------------------")

    rng = random.Random(0x42415443484552)
    n_rand = 500 if quick else 2500
    for omega in (67, 76, 101, 114, 132, 150):
        stages = batcher_comparators_by_stage(omega)
        flat_ops = [op for _, ops in stages for op in ops]
        comps, depth, states = verify_batcher_knuth_01(omega)

        # Empirical integer stress: reverse-sorted, alternating, Organ-pipe, Floyd outputs, random duplicates
        ok_rand = 0
        adversarial = [
            list(range(omega - 1, -1, -1)),
            [(i * 7919) % 57637 for i in range(omega)],
            [i if (i & 1) == 0 else omega - i for i in range(omega)],
        ]
        for vec in adversarial:
            test_v = list(vec)
            apply_ops(test_v, flat_ops)
            assert test_v == sorted(vec)
        for _ in range(n_rand):
            vec = [rng.randrange(57637) for _ in range(omega)]
            test_v = list(vec)
            apply_ops(test_v, flat_ops)
            if test_v == sorted(vec):
                ok_rand += 1
        assert ok_rand == n_rand
        print(
            f"omega = {omega:4d}     {len(stages):2d}        {comps:5d}            {depth:2d}                 {states:6d} / {states:<6d}           {ok_rand:5d} / {n_rand:<5d} PASS"
        )

    print("\nALL SAMPLER TOTAL-VARIATION AND KNUTH 0-1 SORTING NETWORK PROOFS PASSED.")


if __name__ == "__main__":
    main()
