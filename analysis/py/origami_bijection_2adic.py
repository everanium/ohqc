#!/usr/bin/env python3
"""Algebraic, 2-adic, bijectivity, and Strict Avalanche Criterion (SAC)
verification of OrigamiPermute512, OrigamiAONT (128/192/256-bit), and OrigamiAcc.

Usage:
    python3 analysis/py/origami_bijection_2adic.py [--quick]
"""

import hashlib
import random
import struct
import sys

MASK64 = 0xFFFFFFFFFFFFFFFF
MASK32 = 0xFFFFFFFF

ROUNDS = 16
LANE_ROT = [0, 11, 23, 37, 7, 19, 31, 43]
ARX_ROT0 = [13, 29, 41, 53]
ARX_ROT1 = [17, 31, 47, 59]
ARX_ROT2 = [19, 37, 43, 61]
AONT_TAU = [
    0x9E3779B97F4A7C15,
    0xB7E151628AED2A6B,
    0xD1B54A32D192ED03,
    0x94D049BB133111EB,
]
AONT_DOM0 = 0x4F485143414F4E54  # "OHQCAONT"
AONT_DOM1 = 0x56312D42494A4543  # "V1-BIJEC"


def shake256(data: bytes, out_len: int) -> bytes:
    return hashlib.shake_256(data).digest(out_len)


def rotl64(x: int, r: int) -> int:
    r &= 63
    if r == 0:
        return x & MASK64
    return ((x << r) | ((x & MASK64) >> (64 - r))) & MASK64


def rotr64(x: int, r: int) -> int:
    r &= 63
    if r == 0:
        return x & MASK64
    return (((x & MASK64) >> r) | (x << (64 - r))) & MASK64


def bitrev64(x: int) -> int:
    x &= MASK64
    x = ((x & 0x5555555555555555) << 1) | ((x >> 1) & 0x5555555555555555)
    x = ((x & 0x3333333333333333) << 2) | ((x >> 2) & 0x3333333333333333)
    x = ((x & 0x0F0F0F0F0F0F0F0F) << 4) | ((x >> 4) & 0x0F0F0F0F0F0F0F0F)
    x = ((x & 0x00FF00FF00FF00FF) << 8) | ((x >> 8) & 0x00FF00FF00FF00FF)
    x = ((x & 0x0000FFFF0000FFFF) << 16) | ((x >> 16) & 0x0000FFFF0000FFFF)
    return ((x << 32) | (x >> 32)) & MASK64


def v2_64(x: int) -> int:
    x &= MASK64
    if x == 0:
        return 64
    return (x & -x).bit_length() - 1


def build_origami_constants():
    buf = shake256(b"OHQC-ORIGAMI-CONSTANTS-V1", (ROUNDS * 8 * 3 + ROUNDS) * 8)
    round_const, tstep_const, tau_1d, tau_pair = [], [], [], []
    off = 0
    for _ in range(ROUNDS * 8):
        rc = struct.unpack_from("<Q", buf, off)[0]
        off += 8
        tc = struct.unpack_from("<Q", buf, off)[0] | 5
        off += 8
        t1 = (struct.unpack_from("<Q", buf, off)[0] & 0x3FFFFFFFFFFFFFFF) | 0x4000000000000000
        off += 8
        round_const.append(rc)
        tstep_const.append(tc)
        tau_1d.append(t1)
    for _ in range(ROUNDS):
        tp = (struct.unpack_from("<Q", buf, off)[0] & 0x3FFFFFFFFFFFFFFF) | 0x4000000000000000
        off += 8
        tau_pair.append(tp)
    return round_const, tstep_const, tau_1d, tau_pair


ROUND_CONST, TSTEP_CONST, TAU_1D, TAU_PAIR = build_origami_constants()


def fold1d(x: int, tau: int) -> int:
    x &= MASK64
    if x < tau:
        return (tau - 1 - x) & MASK64
    return x


def pair_hyperplane_crease(a: int, b: int, tau_pair: int) -> tuple[int, int]:
    s = (a + b) & MASK64
    if s < tau_pair:
        return b, a
    return a, b


def tstep64(x: int, c: int) -> int:
    x &= MASK64
    return (x + (((x * x) & MASK64) | c)) & MASK64


def tstep64_inv(y: int, c: int) -> int:
    x = 0
    for _ in range(64):
        x = (y - (((x * x) & MASK64) | c)) & MASK64
    return x


def origami_permute512_rounds(st: list[int], n_rounds: int = ROUNDS) -> None:
    for r in range(n_rounds):
        base = r * 8
        for i in range(8):
            x = st[i] ^ ROUND_CONST[base + i]
            x = tstep64(x, TSTEP_CONST[base + i])
            x = rotl64(bitrev64(x), LANE_ROT[i])
            st[i] = fold1d(x, TAU_1D[base + i])
        for j in range(4):
            st[2 * j], st[2 * j + 1] = pair_hyperplane_crease(
                st[2 * j], st[2 * j + 1], TAU_PAIR[r]
            )
        for j in range(4):
            st[2 * j] = (st[2 * j] + st[2 * j + 1]) & MASK64
            st[2 * j + 1] = rotl64(st[2 * j + 1], ARX_ROT0[j]) ^ st[2 * j]
        for j in range(2):
            st[4 * j + 0] = (st[4 * j + 0] + st[4 * j + 2]) & MASK64
            st[4 * j + 2] = rotl64(st[4 * j + 2], ARX_ROT1[2 * j]) ^ st[4 * j + 0]
            st[4 * j + 1] = (st[4 * j + 1] + st[4 * j + 3]) & MASK64
            st[4 * j + 3] = rotl64(st[4 * j + 3], ARX_ROT1[2 * j + 1]) ^ st[4 * j + 1]
        for j in range(4):
            st[j] = (st[j] + st[j + 4]) & MASK64
            st[j + 4] = rotl64(st[j + 4], ARX_ROT2[j]) ^ st[j]


def origami_permute512(st: list[int]) -> None:
    origami_permute512_rounds(st, ROUNDS)


def origami_permute512_inv(st: list[int]) -> None:
    for r in range(ROUNDS - 1, -1, -1):
        for j in range(4):
            st[j + 4] = rotr64(st[j + 4] ^ st[j], ARX_ROT2[j])
            st[j] = (st[j] - st[j + 4]) & MASK64
        for j in range(2):
            st[4 * j + 3] = rotr64(st[4 * j + 3] ^ st[4 * j + 1], ARX_ROT1[2 * j + 1])
            st[4 * j + 1] = (st[4 * j + 1] - st[4 * j + 3]) & MASK64
            st[4 * j + 2] = rotr64(st[4 * j + 2] ^ st[4 * j + 0], ARX_ROT1[2 * j])
            st[4 * j + 0] = (st[4 * j + 0] - st[4 * j + 2]) & MASK64
        for j in range(4):
            st[2 * j + 1] = rotr64(st[2 * j + 1] ^ st[2 * j], ARX_ROT0[j])
            st[2 * j] = (st[2 * j] - st[2 * j + 1]) & MASK64
        for j in range(4):
            st[2 * j], st[2 * j + 1] = pair_hyperplane_crease(
                st[2 * j], st[2 * j + 1], TAU_PAIR[r]
            )
        base = r * 8
        for i in range(8):
            x = fold1d(st[i], TAU_1D[base + i])
            x = bitrev64(rotr64(x, LANE_ROT[i]))
            x = tstep64_inv(x, TSTEP_CONST[base + i])
            st[i] = x ^ ROUND_CONST[base + i]


def derive_aont_keys(param_tag: bytes, pk_digest: bytes, salt: bytes) -> tuple[list[int], list[int]]:
    km = shake256(b"OHQC-v1-AONT" + param_tag + pk_digest + salt, 64)
    return list(struct.unpack_from("<4Q", km, 0)), list(struct.unpack_from("<4Q", km, 32))


def origami_aont(m_bytes: bytes, param_tag: bytes, pk_digest: bytes, salt: bytes) -> bytes:
    K, M = derive_aont_keys(param_tag, pk_digest, salt)
    k_words = len(m_bytes) // 8
    w = list(struct.unpack(f"<{k_words}Q", m_bytes))
    if k_words == 2:
        l, r = (w[0] + K[0]) & MASK64, (w[1] + K[1]) & MASK64
        for rnd in range(8):
            st = [r, K[0], K[1], K[2], K[3], M[0] ^ M[1], AONT_DOM0 ^ 128 ^ rnd, AONT_DOM1 ^ bitrev64(rnd)]
            origami_permute512(st)
            f = st[0] ^ st[4]
            l, r = r, (((l + f) & MASK64) if (rnd & 1) == 0 else (l ^ f))
        res = [fold1d(l ^ M[0], AONT_TAU[0]), fold1d(r ^ M[1], AONT_TAU[1])]
    elif k_words == 3:
        w0, w1, w2 = (w[0] + K[0]) & MASK64, (w[1] + K[1]) & MASK64, (w[2] + K[2]) & MASK64
        for rnd in range(12):
            st = [w1, w2, K[0], K[1], K[2], K[3], AONT_DOM0 ^ 192 ^ rnd, AONT_DOM1 ^ bitrev64(rnd)]
            origami_permute512(st)
            f = st[0] ^ st[4]
            w0, w1, w2 = w1, w2, (((w0 + f) & MASK64) if (rnd & 1) == 0 else (w0 ^ f))
        res = [fold1d(w0 ^ M[0], AONT_TAU[0]), fold1d(w1 ^ M[1], AONT_TAU[1]), fold1d(w2 ^ M[2], AONT_TAU[2])]
    elif k_words == 4:
        l0, l1 = (w[0] + K[0]) & MASK64, (w[1] + K[1]) & MASK64
        r0, r1 = (w[2] + K[2]) & MASK64, (w[3] + K[3]) & MASK64
        for rnd in range(8):
            st = [r0, r1, K[0], K[1], K[2], K[3], AONT_DOM0 ^ 256 ^ rnd, AONT_DOM1 ^ bitrev64(rnd)]
            origami_permute512(st)
            f0, f1 = st[0] ^ st[4], st[1] ^ st[5]
            l0, l1, r0, r1 = r0, r1, (l0 + f0) & MASK64, l1 ^ f1
        res = [
            fold1d(l0 ^ M[0], AONT_TAU[0]),
            fold1d(l1 ^ M[1], AONT_TAU[1]),
            fold1d(r0 ^ M[2], AONT_TAU[2]),
            fold1d(r1 ^ M[3], AONT_TAU[3]),
        ]
    else:
        raise ValueError(k_words)
    return struct.pack(f"<{k_words}Q", *res)


def origami_aont_inv(mp_bytes: bytes, param_tag: bytes, pk_digest: bytes, salt: bytes) -> bytes:
    K, M = derive_aont_keys(param_tag, pk_digest, salt)
    k_words = len(mp_bytes) // 8
    mp = list(struct.unpack(f"<{k_words}Q", mp_bytes))
    if k_words == 2:
        l, r = fold1d(mp[0], AONT_TAU[0]) ^ M[0], fold1d(mp[1], AONT_TAU[1]) ^ M[1]
        for rnd in range(7, -1, -1):
            st = [l, K[0], K[1], K[2], K[3], M[0] ^ M[1], AONT_DOM0 ^ 128 ^ rnd, AONT_DOM1 ^ bitrev64(rnd)]
            origami_permute512(st)
            f = st[0] ^ st[4]
            pl = ((r - f) & MASK64) if (rnd & 1) == 0 else (r ^ f)
            r, l = l, pl
        res = [(l - K[0]) & MASK64, (r - K[1]) & MASK64]
    elif k_words == 3:
        w0 = fold1d(mp[0], AONT_TAU[0]) ^ M[0]
        w1 = fold1d(mp[1], AONT_TAU[1]) ^ M[1]
        w2 = fold1d(mp[2], AONT_TAU[2]) ^ M[2]
        for rnd in range(11, -1, -1):
            st = [w0, w1, K[0], K[1], K[2], K[3], AONT_DOM0 ^ 192 ^ rnd, AONT_DOM1 ^ bitrev64(rnd)]
            origami_permute512(st)
            f = st[0] ^ st[4]
            pw0 = ((w2 - f) & MASK64) if (rnd & 1) == 0 else (w2 ^ f)
            w2, w1, w0 = w1, w0, pw0
        res = [(w0 - K[0]) & MASK64, (w1 - K[1]) & MASK64, (w2 - K[2]) & MASK64]
    elif k_words == 4:
        l0, l1 = fold1d(mp[0], AONT_TAU[0]) ^ M[0], fold1d(mp[1], AONT_TAU[1]) ^ M[1]
        r0, r1 = fold1d(mp[2], AONT_TAU[2]) ^ M[2], fold1d(mp[3], AONT_TAU[3]) ^ M[3]
        for rnd in range(7, -1, -1):
            st = [l0, l1, K[0], K[1], K[2], K[3], AONT_DOM0 ^ 256 ^ rnd, AONT_DOM1 ^ bitrev64(rnd)]
            origami_permute512(st)
            f0, f1 = st[0] ^ st[4], st[1] ^ st[5]
            pl0, pl1 = (r0 - f0) & MASK64, r1 ^ f1
            r0, r1, l0, l1 = l0, l1, pl0, pl1
        res = [(l0 - K[0]) & MASK64, (l1 - K[1]) & MASK64, (r0 - K[2]) & MASK64, (r1 - K[3]) & MASK64]
    else:
        raise ValueError(k_words)
    return struct.pack(f"<{k_words}Q", *res)


def absorb_bytes_256(st: list[int], data: bytes) -> None:
    full = len(data) // 32
    for b in range(full):
        off = b * 32
        for w in range(4):
            st[w] ^= struct.unpack_from("<Q", data, off + w * 8)[0]
        origami_permute512(st)
    rem = len(data) - full * 32
    tail = bytearray(32)
    if rem > 0:
        tail[:rem] = data[full * 32 :]
    tail[rem] = 0x80
    for w in range(4):
        st[w] ^= struct.unpack_from("<Q", tail, w * 8)[0]
    origami_permute512(st)


def origami_acc(u_bytes: bytes, v_bytes: bytes, rho_orig: list[int]) -> list[int]:
    st = list(rho_orig)
    st[4] ^= 0x4F48514341434331  # "OHQCACC1"
    origami_permute512(st)
    absorb_bytes_256(st, u_bytes)
    st[4] ^= 0x4F48514341434332  # "OHQCACC2"
    origami_permute512(st)
    absorb_bytes_256(st, v_bytes)
    st[4] ^= 0x8000000000000000 ^ ((len(u_bytes) & MASK32) << 32) ^ (len(v_bytes) & MASK32)
    origami_permute512(st)
    tag0_3 = st[:4]
    origami_permute512(st)
    return tag0_3 + st[:4]


def check_klimov_shamir(quick: bool) -> None:
    print("=== 1. Klimov-Shamir T_C(x) = x + (x^2 | C) mod 2^w Exhaustive Cycle Verification ===")
    # Exhaustive w = 8 (all 256 constants C in 0..255)
    even_bij = even_sc = 0
    odd_bij = 0
    mod13_sc = 0
    mod57_sc = 0
    for c in range(256):
        img = [(x + (((x * x) & 0xFF) | c)) & 0xFF for x in range(256)]
        is_bij = len(set(img)) == 256
        is_sc = False
        if is_bij:
            cur = 0
            steps = 0
            while True:
                cur = img[cur]
                steps += 1
                if cur == 0 or steps > 256:
                    break
            is_sc = steps == 256
        if (c & 1) == 0:
            even_bij += int(is_bij)
            even_sc += int(is_sc)
        else:
            odd_bij += int(is_bij)
            if (c & 7) in (5, 7):
                mod57_sc += int(is_sc)
            else:
                mod13_sc += int(is_sc)

    assert even_bij == 0 and even_sc == 0
    assert odd_bij == 128
    assert mod13_sc == 0
    assert mod57_sc == 64

    print("  w = 8 (N = 256, exhaustive over all 256 constants C in 0..255):")
    print(f"    Even C (C mod 2 == 0)          : bijective = {even_bij:3d} / 128, single-cycle = {even_sc:2d} / 128")
    print(f"    Odd  C (C mod 2 == 1)          : bijective = {odd_bij:3d} / 128")
    print(f"    Odd  C with C mod 8 in {{1, 3}} : single-cycle (len 256) = {mod13_sc:2d} / 64")
    print(f"    Odd  C with C mod 8 in {{5, 7}} : single-cycle (len 256) = {mod57_sc:2d} / 64  [100%]")

    # Check all 128 OHQC TSTEP_CONST values at w = 16 (N = 65,536)
    n_c16 = 32 if quick else 128
    c16_ok = 0
    for idx in range(n_c16):
        tc = TSTEP_CONST[idx]
        assert (tc & 5) == 5, f"TSTEP_CONST[{idx}] missing (C & 5) == 5 clamp"
        c16 = tc & 0xFFFF
        cur = 0
        steps = 0
        while True:
            cur = (cur + (((cur * cur) & 0xFFFF) | c16)) & 0xFFFF
            steps += 1
            if cur == 0 or steps > 65536:
                break
        if steps == 65536:
            c16_ok += 1
    assert c16_ok == n_c16

    # Negative controls C = 1 and C = 3 at w = 16
    neg_lens = []
    for c_bad in (1, 3):
        cur, steps = 0, 0
        while True:
            cur = (cur + (((cur * cur) & 0xFFFF) | c_bad)) & 0xFFFF
            steps += 1
            if cur == 0 or steps > 65536:
                break
        neg_lens.append(steps)
        assert steps < 65536

    all_clamped = sum(1 for tc in TSTEP_CONST if (tc & 5) == 5)
    assert all_clamped == 128
    print(f"  OHQC TSTEP_CONST[0..127] (C mod 8 in {{5, 7}}): {all_clamped} / 128 clamped")
    print(f"  w = 16 (N = 65,536) single-cycle check       : {c16_ok} / {n_c16} OHQC constants have cycle length 65,536")
    print(f"  w = 16 negative controls (C = 1, C = 3)      : cycle lengths from 0 = {neg_lens[0]}, {neg_lens[1]} (< 65,536)")


def check_2adic_contraction(rng: random.Random, quick: bool) -> None:
    print("\n=== 2. TStep64Inv 2-Adic Hensel Contraction Verification (w = 64) ===")
    trials_per_const = 16 if quick else 64
    total_trials = 0
    min_margin = 64
    exact_64 = 0
    for c in TSTEP_CONST:
        for _ in range(trials_per_const):
            x_true = rng.getrandbits(64)
            y = tstep64(x_true, c)
            x_est = 0
            for t in range(1, 65):
                x_est = (y - (((x_est * x_est) & MASK64) | c)) & MASK64
                val = v2_64(x_est ^ x_true)
                assert val >= t, f"2-adic contraction violated at step {t}: v2={val} < {t}"
                if val - t < min_margin:
                    min_margin = val - t
            if x_est == x_true:
                exact_64 += 1
            total_trials += 1

    assert exact_64 == total_trials
    print(f"  Contraction invariant v2(x_t - x) >= t across t = 1..64 : PASS ({total_trials} / {total_trials} trajectories)")
    print(f"  Minimum observed slack min_t (v2(x_t - x) - t)          : {min_margin} (>= 0)")
    print(f"  Exact 64-bit preimage recovery at t = 64                : {exact_64} / {total_trials} (100.0%)")


def check_involutions_and_2adic_jump(rng: random.Random, quick: bool) -> None:
    print("\n=== 3. Fold1D & PairHyperplaneCrease Involution and 2-Adic Valuation Jump ===")
    tau1d_in_range = sum(1 for t in TAU_1D if 0x4000000000000000 <= t < 0x8000000000000000)
    taup_in_range = sum(1 for t in TAU_PAIR if 0x4000000000000000 <= t < 0x8000000000000000)
    assert tau1d_in_range == 128 and taup_in_range == 16

    # Exhaustive w = 8 involution checks
    f8_ok = 0
    for tau in range(256):
        for x in range(256):
            y = (tau - 1 - x) & 0xFF if x < tau else x
            z = (tau - 1 - y) & 0xFF if y < tau else y
            if z == x:
                f8_ok += 1
    assert f8_ok == 65536

    p8_ok = 0
    for tau in range(0, 256, 16):
        for a in range(256):
            for b in range(256):
                a1, b1 = (b, a) if ((a + b) & 0xFF) < tau else (a, b)
                a2, b2 = (b1, a1) if ((a1 + b1) & 0xFF) < tau else (a1, b1)
                if (a2, b2) == (a, b):
                    p8_ok += 1
    assert p8_ok == 16 * 65536

    # 64-bit boundary + random checks
    n_rand = 2000 if quick else 10000
    f64_ok = 0
    f64_tot = 0
    for tau in TAU_1D:
        for x in (0, 1, tau - 2, tau - 1, tau, tau + 1, MASK64):
            f64_tot += 1
            if fold1d(fold1d(x, tau), tau) == x:
                f64_ok += 1
    for _ in range(n_rand):
        tau = TAU_1D[rng.randrange(128)]
        x = rng.getrandbits(64)
        f64_tot += 1
        if fold1d(fold1d(x, tau), tau) == x:
            f64_ok += 1
    assert f64_ok == f64_tot

    p64_ok = 0
    p64_tot = 0
    for tau in TAU_PAIR:
        for a, b in ((0, 0), (0, tau - 1), (0, tau), (tau - 1, 1), (MASK64, 1), (MASK64, MASK64)):
            p64_tot += 1
            a1, b1 = pair_hyperplane_crease(a, b, tau)
            a2, b2 = pair_hyperplane_crease(a1, b1, tau)
            if (a2, b2) == (a, b):
                p64_ok += 1
    for _ in range(n_rand):
        tau = TAU_PAIR[rng.randrange(16)]
        a, b = rng.getrandbits(64), rng.getrandbits(64)
        p64_tot += 1
        a1, b1 = pair_hyperplane_crease(a, b, tau)
        a2, b2 = pair_hyperplane_crease(a1, b1, tau)
        if (a2, b2) == (a, b):
            p64_ok += 1
    assert p64_ok == p64_tot

    print(f"  Constant clamping [2^62, 2^63)  : TAU_1D = {tau1d_in_range} / 128, TAU_PAIR = {taup_in_range} / 16")
    print(f"  Exhaustive w = 8 involutions    : Fold1D = {f8_ok} / 65536, PairHyperplaneCrease = {p8_ok} / {16 * 65536}")
    print(f"  64-bit boundary + random checks : Fold1D = {f64_ok} / {f64_tot}, PairHyperplaneCrease = {p64_ok} / {p64_tot}")

    # 2-adic valuation jump check on MSB perturbations dx = 2^63 and dx = 2^62
    n_jump = 256 if quick else 1024
    min_dv2_63 = 0
    min_dv2_62 = 0
    sum_v2_after_1r = 0.0
    cnt_v2 = 0
    for _ in range(n_jump):
        st0 = [rng.getrandbits(64) for _ in range(8)]
        st63 = list(st0)
        st63[0] ^= 1 << 63
        st62 = list(st0)
        st62[0] ^= 1 << 62

        # Single-lane pre-ARX jump in lane 0 (LANE_ROT[0] = 0)
        def subround_lane0(w0: int) -> int:
            y = tstep64(w0 ^ ROUND_CONST[0], TSTEP_CONST[0])
            y = rotl64(bitrev64(y), LANE_ROT[0])
            return fold1d(y, TAU_1D[0])

        y0 = subround_lane0(st0[0])
        y63 = subround_lane0(st63[0])
        y62 = subround_lane0(st62[0])
        dv63 = v2_64((y63 - y0) & MASK64) - 63
        dv62 = v2_64((y62 - y0) & MASK64) - 62
        if dv63 < min_dv2_63:
            min_dv2_63 = dv63
        if dv62 < min_dv2_62:
            min_dv2_62 = dv62

        origami_permute512_rounds(st0, 1)
        origami_permute512_rounds(st63, 1)
        for lane in range(8):
            sum_v2_after_1r += v2_64((st63[lane] - st0[lane]) & MASK64)
            cnt_v2 += 1

    assert min_dv2_63 <= -63 and min_dv2_62 <= -62
    print(f"  2-adic valuation jump Delta_v2  : MSB bit 63 -> min Delta_v2 = {min_dv2_63}; bit 62 -> min Delta_v2 = {min_dv2_62}")
    print(f"  Mean output v2 across 8 lanes after 1 round from MSB flip (v2_in = 63): {sum_v2_after_1r / cnt_v2:.3f}")


def check_permute_aont_acc_sac(rng: random.Random, quick: bool) -> None:
    print("\n=== 4. OrigamiPermute512, OrigamiAONT (128/192/256b), and OrigamiAcc Bijectivity & SAC ===")
    # Canonical KAT verification
    st_in = [0x0123456789ABCDEF ^ ((i * 0x9E3779B97F4A7C15) & MASK64) for i in range(8)]
    expected_out = [
        0x946370D21A938507, 0x71DDF292A435C8B6, 0x051F3B77FF28FD94, 0x48FA7A9F4B4917A7,
        0x255BAFDF0E7CC420, 0x2F70993349E05F8D, 0x0E4C9CE06EDDC628, 0x95232A748DB1EE73,
    ]
    st_kat = list(st_in)
    origami_permute512(st_kat)
    assert st_kat == expected_out, "Canonical OrigamiPermute512 KAT mismatch"
    st_back = list(st_kat)
    origami_permute512_inv(st_back)
    assert st_back == st_in, "Canonical OrigamiPermute512Inv KAT mismatch"

    n_rt = 250 if quick else 1000
    rt_ok = 0
    for _ in range(n_rt):
        s0 = [rng.getrandbits(64) for _ in range(8)]
        s1 = list(s0)
        origami_permute512(s1)
        origami_permute512_inv(s1)
        if s1 == s0:
            rt_ok += 1
    assert rt_ok == n_rt
    print(f"  OrigamiPermute512 canonical KAT & round-trip : PASS ({rt_ok} / {n_rt} random states inverted bit-for-bit)")

    # Round-by-round diffusion r in (1, 2, 3, 4, 8, 16)
    n_diff = 32 if quick else 128
    diff_summary = []
    for r_lim in (1, 2, 3, 4, 8, 16):
        hw_sum = 0
        tot_bits = 0
        for _ in range(n_diff):
            base = [rng.getrandbits(64) for _ in range(8)]
            out0 = list(base)
            origami_permute512_rounds(out0, r_lim)
            for lane in range(8):
                bpos = rng.randrange(64)
                pert = list(base)
                pert[lane] ^= 1 << bpos
                origami_permute512_rounds(pert, r_lim)
                hw_sum += sum((out0[w] ^ pert[w]).bit_count() for w in range(8))
                tot_bits += 512
        diff_summary.append(f"r={r_lim}:{hw_sum / tot_bits:.4f}")
    print(f"  OrigamiPermute512 round diffusion (meanHW)   : {', '.join(diff_summary)}")

    # Full 512 x 512 SAC matrix at r = 16
    n_sac = 32 if quick else 128
    sac_counts = [[0] * 512 for _ in range(512)]
    total_hw = 0
    for _ in range(n_sac):
        base = [rng.getrandbits(64) for _ in range(8)]
        out0 = list(base)
        origami_permute512(out0)
        for in_bit in range(512):
            pert = list(base)
            pert[in_bit >> 6] ^= 1 << (in_bit & 63)
            origami_permute512(pert)
            row = sac_counts[in_bit]
            for w in range(8):
                diff = out0[w] ^ pert[w]
                total_hw += diff.bit_count()
                base_out = w << 6
                while diff:
                    lsb = diff & -diff
                    row[base_out + lsb.bit_length() - 1] += 1
                    diff ^= lsb
    min_sac = min(min(row) for row in sac_counts) / n_sac
    max_sac = max(max(row) for row in sac_counts) / n_sac
    mean_hw = total_hw / (n_sac * 512 * 512)
    assert 0.48 <= mean_hw <= 0.52
    print(f"  OrigamiPermute512 512x512 SAC (N={n_sac:3d})        : meanHW = {mean_hw:.5f}, cell range = [{min_sac:.4f}, {max_sac:.4f}]")

    # OrigamiAONT (128, 192, 256 bits) round-trip + full SAC matrix
    for label, ptag, k_bytes in (("OHQC-1 (128b)", b"OHQC-1", 16), ("OHQC-3 (192b)", b"OHQC-3", 24), ("OHQC-5 (256b)", b"OHQC-5", 32)):
        nbits = k_bytes * 8
        aont_rt = 0
        for _ in range(n_rt):
            pkd = rng.randbytes(32)
            salt = rng.randbytes(16)
            m = rng.randbytes(k_bytes)
            mp = origami_aont(m, ptag, pkd, salt)
            m_rec = origami_aont_inv(mp, ptag, pkd, salt)
            if m_rec == m and mp != m:
                aont_rt += 1
        assert aont_rt == n_rt

        n_aont_sac = 24 if quick else 64
        cells = [[0] * nbits for _ in range(nbits)]
        aont_hw = 0
        for _ in range(n_aont_sac):
            pkd = rng.randbytes(32)
            salt = rng.randbytes(16)
            m0 = bytearray(rng.randbytes(k_bytes))
            mp0 = origami_aont(bytes(m0), ptag, pkd, salt)
            for ib in range(nbits):
                m1 = bytearray(m0)
                m1[ib >> 3] ^= 1 << (ib & 7)
                mp1 = origami_aont(bytes(m1), ptag, pkd, salt)
                row = cells[ib]
                for ob_byte in range(k_bytes):
                    d = mp0[ob_byte] ^ mp1[ob_byte]
                    aont_hw += d.bit_count()
                    base_b = ob_byte << 3
                    while d:
                        lsb = d & -d
                        row[base_b + lsb.bit_length() - 1] += 1
                        d ^= lsb
        c_min = min(min(r) for r in cells) / n_aont_sac
        c_max = max(max(r) for r in cells) / n_aont_sac
        m_hw = aont_hw / (n_aont_sac * nbits * nbits)
        assert 0.48 <= m_hw <= 0.52
        print(f"  OrigamiAONT {label:13s} ({nbits}x{nbits} SAC) : RT = {aont_rt}/{n_rt}, meanHW = {m_hw:.5f}, cell range = [{c_min:.4f}, {c_max:.4f}]")

    # OrigamiAcc avalanche & framing boundary check
    n_acc = 64 if quick else 256
    acc_hw = 0
    boundary_distinct = 0
    for _ in range(n_acc):
        rho = [rng.getrandbits(64) for _ in range(8)]
        u = bytearray(rng.randbytes(96))
        v = bytearray(rng.randbytes(96))
        t0 = origami_acc(bytes(u), bytes(v), rho)
        u[rng.randrange(96)] ^= 1 << rng.randrange(8)
        t1 = origami_acc(bytes(u), bytes(v), rho)
        acc_hw += sum((t0[i] ^ t1[i]).bit_count() for i in range(8))

        # Framing boundary shift: (u=A||B, v=C) vs (u=A, v=B||C) with identical concatenation A||B||C
        blob = rng.randbytes(128)
        ta = origami_acc(blob[:64], blob[64:], rho)
        tb = origami_acc(blob[:32], blob[32:], rho)
        if ta != tb:
            boundary_distinct += 1
    acc_mean = acc_hw / (n_acc * 512)
    assert boundary_distinct == n_acc and 0.48 <= acc_mean <= 0.52
    print(f"  OrigamiAcc 512-bit tag sensitivity & framing : meanHW = {acc_mean:.5f}, boundary-shift distinct = {boundary_distinct}/{n_acc}")


def main() -> None:
    quick = "--quick" in sys.argv[1:] or "quick" in sys.argv[1:]
    rng = random.Random(0x4F48514332303236)
    check_klimov_shamir(quick)
    check_2adic_contraction(rng, quick)
    check_involutions_and_2adic_jump(rng, quick)
    check_permute_aont_acc_sac(rng, quick)
    print("\nALL ORIGAMI BIJECTIVITY, 2-ADIC CONTRACTION, AND SAC CHECKS PASSED.")


if __name__ == "__main__":
    main()
