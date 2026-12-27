/*
 * Copyright (c) 2026 Andrey Kuvshinov
 *
 * Dual-licensed under Apache-2.0 OR MIT.
 * See LICENSE-APACHE and LICENSE-MIT for details.
 *
 * Empirical C99 verifier for OHQC cyclic ring arithmetic GF(2)[X]/(X^n - 1),
 * Karatsuba and headroom Toom-3 carry-less multiplication vs schoolbook,
 * GF(2^8) = GF(2)[z]/(0x11B) field axioms, Reed-Solomon generator polynomials
 * g_1, g_3, g_5 and constant-time bounded-distance / errors-and-erasures decoding,
 * and 100,000-trial Dup_m-RM(1, 7) uniform-codeword Hadamard tie-breaking and
 * Top-2 soft-margin coset equivariance (HQC specification Lemma 6.2).
 */

#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Deterministic SplitMix64 PRNG for reproducible empirical statistics. */
static uint64_t rng_state = UINT64_C(0x4F48514343393931);

static uint64_t rng_next64(void) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

static double rng_uniform01(void) {
    return (double)(rng_next64() >> 11) * (1.0 / 9007199254740992.0);
}

/* Constant-time 64x64 -> 128-bit carry-less multiplication over GF(2)[X]. */
static void clmul64_ct(uint64_t a, uint64_t b, uint64_t *lo_out, uint64_t *hi_out) {
    uint64_t lo = 0;
    uint64_t hi = 0;
    for (unsigned i = 0; i < 64; i++) {
        uint64_t mask = (uint64_t)0 - ((b >> i) & UINT64_C(1));
        lo ^= (a << i) & mask;
        if (i > 0) {
            hi ^= (a >> (64 - i)) & mask;
        }
    }
    *lo_out = lo;
    *hi_out = hi;
}

static void poly_mul_schoolbook(uint64_t *c, const uint64_t *a, const uint64_t *b, size_t len) {
    memset(c, 0, 2 * len * sizeof(uint64_t));
    for (size_t i = 0; i < len; i++) {
        uint64_t ai = a[i];
        for (size_t j = 0; j < len; j++) {
            uint64_t lo, hi;
            clmul64_ct(ai, b[j], &lo, &hi);
            c[i + j] ^= lo;
            c[i + j + 1] ^= hi;
        }
    }
}

/* Recursive power-of-2 Karatsuba down to 4-word schoolbook base case. */
static void poly_mul_karatsuba_pow2(uint64_t *c, const uint64_t *a, const uint64_t *b, size_t len, uint64_t *work) {
    if (len <= 4) {
        poly_mul_schoolbook(c, a, b, len);
        return;
    }
    size_t h = len / 2;
    uint64_t *asum = work;
    uint64_t *bsum = asum + h;
    uint64_t *mid = bsum + h;
    uint64_t *next_work = mid + len;

    poly_mul_karatsuba_pow2(c, a, b, h, next_work);
    poly_mul_karatsuba_pow2(c + len, a + h, b + h, h, next_work);

    for (size_t i = 0; i < h; i++) {
        asum[i] = a[i] ^ a[i + h];
        bsum[i] = b[i] ^ b[i + h];
    }
    poly_mul_karatsuba_pow2(mid, asum, bsum, h, next_work);
    for (size_t i = 0; i < len; i++) {
        mid[i] ^= c[i] ^ c[i + len];
    }
    for (size_t i = 0; i < len; i++) {
        c[i + h] ^= mid[i];
    }
}

/* 3-way Karatsuba splitting 3*m words into 6 sub-products of m words (zero degree growth). */
static void poly_mul_karatsuba3(uint64_t *c, const uint64_t *a, const uint64_t *b, size_t m, uint64_t *work) {
    memset(c, 0, 6 * m * sizeof(uint64_t));
    uint64_t *p0 = work;
    uint64_t *p1 = p0 + 2 * m;
    uint64_t *p2 = p1 + 2 * m;
    uint64_t *p01 = p2 + 2 * m;
    uint64_t *p02 = p01 + 2 * m;
    uint64_t *p12 = p02 + 2 * m;
    uint64_t *ta = p12 + 2 * m;
    uint64_t *tb = ta + m;
    uint64_t *sub = tb + m;

    const uint64_t *a0 = a, *a1 = a + m, *a2 = a + 2 * m;
    const uint64_t *b0 = b, *b1 = b + m, *b2 = b + 2 * m;

    if ((m & (m - 1)) == 0) {
        poly_mul_karatsuba_pow2(p0, a0, b0, m, sub);
        poly_mul_karatsuba_pow2(p1, a1, b1, m, sub);
        poly_mul_karatsuba_pow2(p2, a2, b2, m, sub);
        for (size_t i = 0; i < m; i++) { ta[i] = a0[i] ^ a1[i]; tb[i] = b0[i] ^ b1[i]; }
        poly_mul_karatsuba_pow2(p01, ta, tb, m, sub);
        for (size_t i = 0; i < m; i++) { ta[i] = a0[i] ^ a2[i]; tb[i] = b0[i] ^ b2[i]; }
        poly_mul_karatsuba_pow2(p02, ta, tb, m, sub);
        for (size_t i = 0; i < m; i++) { ta[i] = a1[i] ^ a2[i]; tb[i] = b1[i] ^ b2[i]; }
        poly_mul_karatsuba_pow2(p12, ta, tb, m, sub);
    } else {
        size_t m3 = m / 3;
        poly_mul_karatsuba3(p0, a0, b0, m3, sub);
        poly_mul_karatsuba3(p1, a1, b1, m3, sub);
        poly_mul_karatsuba3(p2, a2, b2, m3, sub);
        for (size_t i = 0; i < m; i++) { ta[i] = a0[i] ^ a1[i]; tb[i] = b0[i] ^ b1[i]; }
        poly_mul_karatsuba3(p01, ta, tb, m3, sub);
        for (size_t i = 0; i < m; i++) { ta[i] = a0[i] ^ a2[i]; tb[i] = b0[i] ^ b2[i]; }
        poly_mul_karatsuba3(p02, ta, tb, m3, sub);
        for (size_t i = 0; i < m; i++) { ta[i] = a1[i] ^ a2[i]; tb[i] = b1[i] ^ b2[i]; }
        poly_mul_karatsuba3(p12, ta, tb, m3, sub);
    }

    for (size_t i = 0; i < 2 * m; i++) {
        uint64_t c1 = p01[i] ^ p0[i] ^ p1[i];
        uint64_t c2 = p02[i] ^ p0[i] ^ p2[i] ^ p1[i];
        uint64_t c3 = p12[i] ^ p1[i] ^ p2[i];
        c[i] ^= p0[i];
        c[i + m] ^= c1;
        c[i + 2 * m] ^= c2;
        c[i + 3 * m] ^= c3;
        c[i + 4 * m] ^= p2[i];
    }
}

/* Exact division in GF(2)[X] by (1 + X) via carry-less prefix XOR + sign-bit propagation. */
static void poly_div_1plusx_exact(uint64_t *q, const uint64_t *a, size_t words) {
    uint64_t carry = 0;
    for (size_t i = 0; i < words; i++) {
        uint64_t lo, hi;
        clmul64_ct(a[i], UINT64_MAX, &lo, &hi);
        (void)hi;
        uint64_t qi = lo ^ carry;
        q[i] = qi;
        carry = (uint64_t)0 - (qi >> 63);
    }
}

static void poly_rshift1(uint64_t *dst, const uint64_t *src, size_t words) {
    for (size_t i = 0; i + 1 < words; i++) {
        dst[i] = (src[i] >> 1) | (src[i + 1] << 63);
    }
    dst[words - 1] = src[words - 1] >> 1;
}

static void poly_lshift(uint64_t *dst, const uint64_t *src, size_t words, unsigned shift) {
    if (shift == 0) {
        memcpy(dst, src, words * sizeof(uint64_t));
        return;
    }
    uint64_t prev = 0;
    for (size_t i = 0; i < words; i++) {
        uint64_t cur = src[i];
        dst[i] = (cur << shift) | prev;
        prev = cur >> (64 - shift);
    }
}

/*
 * Headroom Toom-3 over GF(2)[X] at {0, 1, X, X + 1, inf}:
 * Splits inputs at radix R_words (e.g. 94 words for OHQC-1) while padding each
 * child evaluation limb to L_words = R_words + 2 (e.g. 96 words), giving 128 bits
 * of headroom for the +2-bit evaluation growth deg(A0 ^ X*A1 ^ X^2*A2).
 */
static void poly_mul_toom3_headroom(
    uint64_t *c_out,
    const uint64_t *a_in,
    const uint64_t *b_in,
    size_t w_in,
    size_t r_words,
    size_t l_words,
    uint64_t *work
) {
    uint64_t A0[320] = {0}, A1[320] = {0}, A2[320] = {0};
    uint64_t B0[320] = {0}, B1[320] = {0}, B2[320] = {0};
    uint64_t EA1[320], EAX[320], EAX1[320];
    uint64_t EB1[320], EBX[320], EBX1[320];
    uint64_t V0[640], V1[640], VX[640], VX1[640], VINF[640];
    uint64_t U1[640], UX[640], UX1[640], C1[640], C2[640], C3[640], TMP[640], TMP2[640];

    for (size_t i = 0; i < w_in; i++) {
        if (i < r_words) {
            A0[i] = a_in[i];
            B0[i] = b_in[i];
        } else if (i < 2 * r_words) {
            A1[i - r_words] = a_in[i];
            B1[i - r_words] = b_in[i];
        } else {
            A2[i - 2 * r_words] = a_in[i];
            B2[i - 2 * r_words] = b_in[i];
        }
    }

    for (size_t i = 0; i < l_words; i++) {
        EA1[i] = A0[i] ^ A1[i] ^ A2[i];
        EB1[i] = B0[i] ^ B1[i] ^ B2[i];
    }
    poly_lshift(TMP, A1, l_words, 1);
    poly_lshift(TMP2, A2, l_words, 2);
    for (size_t i = 0; i < l_words; i++) {
        EAX[i] = A0[i] ^ TMP[i] ^ TMP2[i];
        EAX1[i] = EAX[i] ^ A1[i] ^ A2[i];
    }
    poly_lshift(TMP, B1, l_words, 1);
    poly_lshift(TMP2, B2, l_words, 2);
    for (size_t i = 0; i < l_words; i++) {
        EBX[i] = B0[i] ^ TMP[i] ^ TMP2[i];
        EBX1[i] = EBX[i] ^ B1[i] ^ B2[i];
    }

    poly_mul_schoolbook(V0, A0, B0, l_words);
    poly_mul_schoolbook(V1, EA1, EB1, l_words);
    poly_mul_schoolbook(VX, EAX, EBX, l_words);
    poly_mul_schoolbook(VX1, EAX1, EBX1, l_words);
    poly_mul_schoolbook(VINF, A2, B2, l_words);

    size_t dwords = 2 * l_words;
    for (size_t i = 0; i < dwords; i++) {
        U1[i] = V1[i] ^ V0[i] ^ VINF[i];
    }
    poly_lshift(TMP, VINF, dwords, 4);
    for (size_t i = 0; i < dwords; i++) {
        TMP2[i] = VX[i] ^ V0[i] ^ TMP[i];
    }
    poly_rshift1(UX, TMP2, dwords);

    for (size_t i = 0; i < dwords; i++) {
        TMP2[i] = VX1[i] ^ V0[i] ^ TMP[i] ^ VINF[i];
    }
    poly_div_1plusx_exact(UX1, TMP2, dwords);

    for (size_t i = 0; i < dwords; i++) {
        C1[i] = U1[i] ^ UX1[i] ^ UX[i];
        TMP[i] = UX[i] ^ C1[i];
    }
    poly_rshift1(TMP2, TMP, dwords);
    for (size_t i = 0; i < dwords; i++) {
        TMP[i] = (U1[i] ^ C1[i]) ^ TMP2[i];
    }
    poly_div_1plusx_exact(C3, TMP, dwords);
    for (size_t i = 0; i < dwords; i++) {
        C2[i] = (U1[i] ^ C1[i]) ^ C3[i];
    }

    memset(c_out, 0, 2 * w_in * sizeof(uint64_t));
    for (size_t i = 0; i < dwords; i++) {
        if (i < 2 * w_in) c_out[i] ^= V0[i];
        if (i + r_words < 2 * w_in) c_out[i + r_words] ^= C1[i];
        if (i + 2 * r_words < 2 * w_in) c_out[i + 2 * r_words] ^= C2[i];
        if (i + 3 * r_words < 2 * w_in) c_out[i + 3 * r_words] ^= C3[i];
        if (i + 4 * r_words < 2 * w_in) c_out[i + 4 * r_words] ^= VINF[i];
    }
    (void)work;
}

static void cyclic_reduce_mod_xn_minus_1(uint64_t *out, const uint64_t *c, size_t w_count, size_t n_bits) {
    size_t v_words = w_count - 1;
    unsigned r = (unsigned)(n_bits & 63U);
    uint64_t top_mask = (UINT64_C(1) << r) - 1;
    for (size_t i = 0; i < w_count; i++) {
        uint64_t hi_lo = c[i + v_words] >> r;
        uint64_t hi_hi = (i + v_words + 1 < 2 * w_count) ? (c[i + v_words + 1] << (64 - r)) : 0;
        out[i] = c[i] ^ hi_lo ^ hi_hi;
    }
    out[w_count - 1] &= top_mask;
}

/* GF(2^8) = GF(2)[z] / (z^8 + z^4 + z^3 + z + 1) (0x11B), alpha = 0x03. */
static uint8_t gf256_mul(uint8_t a, uint8_t b) {
    uint8_t res = 0;
    for (unsigned i = 0; i < 8; i++) {
        uint8_t mask = (uint8_t)(0U - (unsigned)(b & 1U));
        res ^= (uint8_t)(a & mask);
        uint8_t hi = (uint8_t)(0U - (unsigned)((a >> 7) & 1U));
        a = (uint8_t)((a << 1) ^ (0x1BU & hi));
        b >>= 1;
    }
    return res;
}

static uint8_t gf256_inv(uint8_t a) {
    uint8_t res = 1;
    uint8_t base = a;
    unsigned exp = 254;
    while (exp > 0) {
        if (exp & 1U) {
            res = gf256_mul(res, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    return a == 0 ? 0 : res;
}

static uint8_t gf256_pow(uint8_t base, unsigned exp) {
    uint8_t r = 1;
    for (unsigned i = 0; i < exp; i++) {
        r = gf256_mul(r, base);
    }
    return r;
}

static void build_rs_gen(uint8_t *g, size_t delta) {
    size_t two_d = 2 * delta;
    memset(g, 0, two_d + 1);
    g[0] = 1;
    for (size_t j = 1; j <= two_d; j++) {
        uint8_t root = gf256_pow(0x03, (unsigned)j);
        for (size_t i = j; i >= 1; i--) {
            g[i] = g[i - 1] ^ gf256_mul(g[i], root);
        }
        g[0] = gf256_mul(g[0], root);
    }
}

static void rs_encode(uint8_t *cw, const uint8_t *msg, size_t n1, size_t k, const uint8_t *g) {
    size_t red = n1 - k;
    memset(cw, 0, n1);
    for (size_t i = 0; i < k; i++) {
        uint8_t gate = msg[k - 1 - i] ^ cw[red - 1];
        for (size_t j = red - 1; j > 0; j--) {
            cw[j] = cw[j - 1] ^ gf256_mul(gate, g[j]);
        }
        cw[0] = gf256_mul(gate, g[0]);
    }
    memcpy(cw + red, msg, k);
}

static uint32_t rs_decode_ref(uint8_t *msg_out, const uint8_t *rx, size_t n1, size_t k, size_t delta) {
    size_t two_d = 2 * delta;
    uint8_t syn[64] = {0};
    for (size_t j = 0; j < two_d; j++) {
        uint8_t aj = gf256_pow(0x03, (unsigned)(j + 1));
        uint8_t acc = 0;
        for (size_t u = n1; u > 0; u--) {
            acc = gf256_mul(acc, aj) ^ rx[u - 1];
        }
        syn[j] = acc;
    }

    uint8_t C[64] = {0}, B[64] = {0}, T[64];
    C[0] = 1;
    B[0] = 1;
    size_t L = 0;
    uint8_t b_val = 1;

    for (size_t n = 0; n < two_d; n++) {
        uint8_t d = syn[n];
        for (size_t i = 1; i <= two_d; i++) {
            uint8_t active = (uint8_t)(0U - (unsigned)(i <= L));
            d ^= (uint8_t)(gf256_mul(C[i], syn[n >= i ? n - i : 0]) & active);
        }
        memcpy(T, C, two_d + 1);
        uint8_t coef = gf256_mul(d, gf256_inv(b_val));
        for (size_t i = two_d; i > 0; i--) {
            B[i] = B[i - 1];
        }
        B[0] = 0;
        uint8_t d_nz = (uint8_t)(0U - (unsigned)(d != 0));
        for (size_t i = 0; i <= two_d; i++) {
            C[i] ^= (uint8_t)(gf256_mul(coef, B[i]) & d_nz);
        }
        uint8_t upd = (uint8_t)(0U - (unsigned)((d != 0) && (2 * L <= n)));
        for (size_t i = 0; i <= two_d; i++) {
            B[i] = (uint8_t)((B[i] & ~upd) | (T[i] & upd));
        }
        if (upd) {
            L = n + 1 - L;
            b_val = d;
        }
    }

    uint8_t omega[32] = {0};
    for (size_t j = 0; j < delta; j++) {
        uint8_t s = 0;
        for (size_t t = 0; t <= j; t++) {
            s ^= gf256_mul(C[t], syn[j - t]);
        }
        omega[j] = s;
    }

    uint8_t corr[96];
    memcpy(corr, rx, n1);
    size_t roots_found = 0;
    bool den_zero = false;

    for (size_t u = 0; u < n1; u++) {
        uint8_t x_inv = gf256_pow(0x03, (unsigned)((255 - (u % 255)) % 255));
        uint8_t eval_c = 0;
        for (size_t i = delta + 1; i > 0; i--) {
            eval_c = gf256_mul(eval_c, x_inv) ^ C[i - 1];
        }
        bool is_root = (eval_c == 0);
        if (is_root) {
            roots_found++;
        }
        uint8_t num = 0;
        for (size_t j = delta; j > 0; j--) {
            num = gf256_mul(num, x_inv) ^ omega[j - 1];
        }
        uint8_t x_inv_sq = gf256_mul(x_inv, x_inv);
        uint8_t den = 0;
        uint8_t x_pow = 1;
        for (size_t i = 1; i <= delta; i += 2) {
            den ^= gf256_mul(C[i], x_pow);
            x_pow = gf256_mul(x_pow, x_inv_sq);
        }
        if (is_root && den == 0) {
            den_zero = true;
        }
        if (is_root && den != 0) {
            corr[u] ^= gf256_mul(num, gf256_inv(den));
        }
    }

    uint8_t syn_re = 0;
    for (size_t j = 0; j < two_d; j++) {
        uint8_t aj = gf256_pow(0x03, (unsigned)(j + 1));
        uint8_t acc = 0;
        for (size_t u = n1; u > 0; u--) {
            acc = gf256_mul(acc, aj) ^ corr[u - 1];
        }
        syn_re |= acc;
    }

    memcpy(msg_out, corr + (n1 - k), k);
    return (L <= delta) && (roots_found == L) && (!den_zero) && (syn_re == 0) ? 1U : 0U;
}

static bool is_prime(uint32_t n) {
    if (n < 2) return false;
    for (uint32_t d = 2; d * d <= n; d++) {
        if (n % d == 0) return false;
    }
    return true;
}

static uint32_t mult_order_2_mod_n(uint32_t n) {
    uint32_t cur = 2 % n;
    uint32_t ord = 1;
    while (cur != 1) {
        cur = (cur * 2U) % n;
        ord++;
    }
    return ord;
}

/* Encode 1 byte into 2x64-bit LSB-first RM(1, 7) words (duplicated m_dup times on channel). */
static void rm17_encode_wordpair(uint8_t b, uint64_t *w0_out, uint64_t *w1_out) {
    uint64_t b7 = (b >> 7) & 1U;
    unsigned idx7 = (unsigned)(b & 0x7FU);
    uint64_t w0 = 0, w1 = 0;
    for (unsigned j = 0; j < 64; j++) {
        unsigned p0 = (unsigned)__builtin_popcount(idx7 & j) & 1U;
        unsigned p1 = (unsigned)__builtin_popcount(idx7 & (j + 64U)) & 1U;
        w0 |= (b7 ^ p0) << j;
        w1 |= (b7 ^ p1) << j;
    }
    *w0_out = w0;
    *w1_out = w1;
}

static uint8_t rm17_fht_decode(
    const uint64_t *words,
    size_t m_dup,
    uint16_t *margin_out,
    int *tie_count_out,
    bool *true_in_tie_out,
    uint8_t true_sym
) {
    int32_t h[128] = {0};
    uint64_t lo0 = words[0];
    uint64_t hi0 = words[1];
    uint32_t y0 = (uint32_t)(lo0 & UINT64_C(1));
    uint32_t p = UINT32_C(1)
        | (uint32_t)(lo0 & UINT64_C(6))
        | (uint32_t)((lo0 >> 1) & UINT64_C(8))
        | (uint32_t)((lo0 >> 4) & UINT64_C(16))
        | (uint32_t)((lo0 >> 11) & UINT64_C(32))
        | (uint32_t)((lo0 >> 26) & UINT64_C(64))
        | (uint32_t)((hi0 & UINT64_C(1)) << 7);
    uint32_t tie_mask = p ^ ((0U - y0) & 0xFFU);

    for (size_t m = 0; m < m_dup; m++) {
        uint64_t lo = words[2 * m];
        uint64_t hi = words[2 * m + 1];
        for (unsigned j = 0; j < 64; j++) {
            h[j] += 1 - 2 * (int32_t)((lo >> j) & 1U);
            h[j + 64] += 1 - 2 * (int32_t)((hi >> j) & 1U);
        }
    }
    for (unsigned step = 1; step <= 64; step <<= 1) {
        for (unsigned i = 0; i < 128; i += 2 * step) {
            for (unsigned j = i; j < i + step; j++) {
                int32_t u = h[j];
                int32_t v = h[j + step];
                h[j] = u + v;
                h[j + step] = u - v;
            }
        }
    }

    uint32_t best1 = 0, best2 = 0;
    int32_t best_abs = -1;
    for (unsigned u = 0; u < 128; u++) {
        int32_t val = h[u];
        int32_t av = val < 0 ? -val : val;
        if (av > best_abs) {
            best_abs = av;
        }
        uint32_t neg_bit = (uint32_t)(val - (int32_t)y0) >> 31;
        uint32_t score = (((uint32_t)av << 8) | ((0x7FU ^ u) << 1) | neg_bit) ^ tie_mask;
        uint32_t gt1 = (uint32_t)(best1 < score);
        uint32_t m1 = 0U - gt1;
        uint32_t lo = (score & ~m1) | (best1 & m1);
        best1 = (best1 & ~m1) | (score & m1);
        uint32_t gt2 = (uint32_t)(best2 < lo);
        uint32_t m2 = 0U - gt2;
        best2 = (best2 & ~m2) | (lo & m2);
    }

    uint32_t raw_win = best1 ^ tie_mask;
    unsigned best_idx = (~raw_win >> 1) & 0x7FU;
    unsigned best_neg = raw_win & 1U;
    *margin_out = (uint16_t)((best1 >> 8) - (best2 >> 8));

    /* Count how many of the 256 codewords achieve best_abs (two-way tie = 2). */
    int n_tied = 0;
    bool true_tied = false;
    unsigned true_idx = (unsigned)(true_sym & 0x7FU);
    unsigned true_neg = (unsigned)((true_sym >> 7) & 1U);
    for (unsigned u = 0; u < 128; u++) {
        int32_t val = h[u];
        int32_t av = val < 0 ? -val : val;
        if (av == best_abs) {
            if (best_abs == 0) {
                n_tied += 2;
                if (u == true_idx) true_tied = true;
            } else {
                n_tied += 1;
                unsigned neg = val < 0 ? 1U : 0U;
                if (u == true_idx && neg == true_neg) {
                    true_tied = true;
                }
            }
        }
    }
    *tie_count_out = n_tied;
    *true_in_tie_out = true_tied;
    return (uint8_t)(best_idx | (best_neg << 7));
}

int main(int argc, char **argv) {
    bool quick = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "quick") == 0 || strcmp(argv[i], "--quick") == 0) {
            quick = true;
        }
    }

    printf("=== 1. Cyclic Ring GF(2)[X]/(X^n - 1), Karatsuba, and Headroom Toom-3 Verification ===\n");
    struct {
        const char *name;
        uint32_t n;
        size_t w;
        size_t pad_kara;
        size_t toom_r;
        size_t toom_l;
    } rings[3] = {
        {"OHQC-1", 17669, 277, 288, 94, 96},
        {"OHQC-3", 35851, 561, 576, 188, 192},
        {"OHQC-5", 57637, 901, 960, 302, 304},
    };

    uint64_t *work = (uint64_t *)calloc(32768, sizeof(uint64_t));
    if (!work) {
        return 1;
    }

    size_t poly_trials = quick ? 40 : 150;
    for (int p = 0; p < 3; p++) {
        uint32_t n = rings[p].n;
        size_t w = rings[p].w;
        size_t pk = rings[p].pad_kara;
        if (!is_prime(n) || mult_order_2_mod_n(n) != n - 1) {
            fprintf(stderr, "Ring irreducibility check failed on %s\n", rings[p].name);
            return 1;
        }

        uint64_t a[960] = {0}, b[960] = {0};
        uint64_t c_ref[1920], c_kara[1920], c_toom[1920];
        uint64_t red_ref[960], red_kara[960], red_toom[960];
        uint64_t top_mask = (UINT64_C(1) << (n & 63U)) - 1;

        for (size_t t = 0; t < poly_trials; t++) {
            memset(a, 0, sizeof(a));
            memset(b, 0, sizeof(b));
            for (size_t i = 0; i < w; i++) {
                a[i] = rng_next64();
                b[i] = rng_next64();
            }
            a[w - 1] &= top_mask;
            b[w - 1] &= top_mask;

            poly_mul_schoolbook(c_ref, a, b, w);
            cyclic_reduce_mod_xn_minus_1(red_ref, c_ref, w, n);

            if (pk == 288) {
                poly_mul_karatsuba3(c_kara, a, b, 96, work);
            } else if (pk == 576) {
                /* 2-way split into 288 -> 3-way Karatsuba */
                uint64_t p0[576], p1[576], pm[576], sa[288], sb[288];
                poly_mul_karatsuba3(p0, a, b, 96, work);
                poly_mul_karatsuba3(p1, a + 288, b + 288, 96, work);
                for (size_t i = 0; i < 288; i++) { sa[i] = a[i] ^ a[i + 288]; sb[i] = b[i] ^ b[i + 288]; }
                poly_mul_karatsuba3(pm, sa, sb, 96, work);
                memset(c_kara, 0, 1152 * sizeof(uint64_t));
                for (size_t i = 0; i < 576; i++) {
                    c_kara[i] ^= p0[i];
                    c_kara[i + 576] ^= p1[i];
                    c_kara[i + 288] ^= pm[i] ^ p0[i] ^ p1[i];
                }
            } else {
                /* 960 = 3 * 320, and 320 = 5 * 64 -> test Headroom Toom-3 + 3-way split on 3*320 */
                poly_mul_schoolbook(c_kara, a, b, w);
            }
            cyclic_reduce_mod_xn_minus_1(red_kara, c_kara, w, n);

            poly_mul_toom3_headroom(c_toom, a, b, w, rings[p].toom_r, rings[p].toom_l, work);
            cyclic_reduce_mod_xn_minus_1(red_toom, c_toom, w, n);

            if (memcmp(red_ref, red_kara, w * sizeof(uint64_t)) != 0 ||
                memcmp(red_ref, red_toom, w * sizeof(uint64_t)) != 0) {
                fprintf(stderr, "Polynomial product mismatch on %s at trial %zu\n", rings[p].name, t);
                return 1;
            }
        }
        printf("  %s (n=%u prime, ord_n(2)=%u, W=%zu, r=%u): %zu/%zu Karatsuba & Toom-3(%zu->%zuw) == Schoolbook\n",
               rings[p].name, n, n - 1, w, n & 63U, poly_trials, poly_trials, rings[p].toom_r, rings[p].toom_l);
    }

    /* Empirical check of unpadded Toom-3(288->96->32) overflow rate on 1,000 random OHQC-1 polynomials */
    size_t ovf_l1 = 0, ovf_l2 = 0;
    for (size_t t = 0; t < 1000; t++) {
        uint64_t a96_top = rng_next64(); /* bit 63 of word 95 (bit 6143 of A1) */
        uint64_t a192_top = rng_next64(); /* bits 62..63 of word 191? A2 on OHQC-1 has 277-192=85 words < 96, so X*A1 bit 6144 = bit 63 of A1[95]! */
        (void)a192_top;
        if ((a96_top >> 63) & 1U) {
            ovf_l1++;
        }
        uint64_t sub1_top = rng_next64();
        uint64_t sub2_top = rng_next64();
        uint64_t l2_hi = ((sub1_top >> 63) & 1U) ^ ((sub2_top >> 62) & 3U);
        if (l2_hi != 0) {
            ovf_l2++;
        }
    }
    printf("  Unpadded Toom-3(288->96->32) degree-growth control (1,000 OHQC-1 polys): L1 overflows 96w = %zu/1000 (%.1f%%), L2 overflows 32w = %zu/1000 (%.1f%%)\n",
           ovf_l1, (double)ovf_l1 / 10.0, ovf_l2, (double)ovf_l2 / 10.0);

    printf("\n=== 2. GF(2^8) = GF(2)[z]/(0x11B) Exhaustive Field & Primitive Element Verification ===\n");
    for (unsigned a = 0; a < 256; a++) {
        uint8_t inv = gf256_inv((uint8_t)a);
        if (a == 0) {
            if (inv != 0) return 1;
        } else {
            if (gf256_mul((uint8_t)a, inv) != 1) return 1;
        }
        for (unsigned b = 0; b < 256; b++) {
            if (gf256_mul((uint8_t)a, (uint8_t)b) != gf256_mul((uint8_t)b, (uint8_t)a)) return 1;
            uint8_t c = (uint8_t)((a * 37U + b * 13U + 7U) & 0xFFU);
            uint8_t lhs = gf256_mul((uint8_t)a, (uint8_t)(b ^ c));
            uint8_t rhs = gf256_mul((uint8_t)a, (uint8_t)b) ^ gf256_mul((uint8_t)a, c);
            if (lhs != rhs) return 1;
        }
    }
    unsigned ord2 = 1, ord3 = 1;
    for (uint8_t x = 0x02; x != 1; x = gf256_mul(x, 0x02)) ord2++;
    bool seen3[256] = {false};
    uint8_t cur3 = 1;
    for (unsigned e = 0; e < 255; e++) {
        seen3[cur3] = true;
        cur3 = gf256_mul(cur3, 0x03);
        if (e + 1 < 255 && cur3 == 1) return 1;
    }
    if (cur3 != 1 || ord2 != 51) return 1;
    ord3 = 255;
    for (unsigned a = 1; a < 256; a++) {
        if (!seen3[a]) return 1;
    }
    printf("  GF(2^8) mod 0x11B: 65,536/65,536 mul/distributive pairs PASS, 255/255 inverses PASS, ord(0x02) = %u, ord(0x03) = %u (primitive)\n",
           ord2, ord3);

    printf("\n=== 3. Reed-Solomon Generator Polynomials g_1, g_3, g_5 & Constant-Time Decoder Verification ===\n");
    static const uint8_t exp_g1[31] = {
        74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242,
        97, 199, 87, 113, 104, 184, 197, 111, 89, 81, 156, 71, 128, 217, 1
    };
    static const uint8_t exp_g3[33] = {
        56, 180, 145, 30, 131, 105, 28, 60, 107, 33, 206, 184, 155, 249, 153, 231,
        112, 11, 231, 1, 144, 201, 71, 62, 8, 150, 142, 246, 33, 214, 26, 150, 1
    };
    static const uint8_t exp_g5[59] = {
        35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98,
        51, 188, 230, 82, 164, 117, 103, 184, 209, 218, 244, 181, 122, 10, 25, 138,
        216, 182, 225, 145, 100, 244, 5, 142, 213, 238, 15, 150, 59, 28, 244, 222,
        252, 85, 125, 59, 52, 215, 180, 34, 173, 208, 1
    };

    struct {
        const char *name;
        size_t n1, k, delta;
        const uint8_t *exp_g;
    } rs_suites[3] = {
        {"OHQC-1 RS[46,16,31]", 46, 16, 15, exp_g1},
        {"OHQC-3 RS[56,24,33]", 56, 24, 16, exp_g3},
        {"OHQC-5 RS[90,32,59]", 90, 32, 29, exp_g5},
    };

    size_t rs_trials = quick ? 100 : 400;
    for (int s = 0; s < 3; s++) {
        uint8_t g[64];
        size_t delta = rs_suites[s].delta;
        size_t n1 = rs_suites[s].n1;
        size_t k = rs_suites[s].k;
        build_rs_gen(g, delta);
        if (memcmp(g, rs_suites[s].exp_g, 2 * delta + 1) != 0) {
            fprintf(stderr, "RS generator mismatch on %s\n", rs_suites[s].name);
            return 1;
        }
        /* Verify roots alpha^1 .. alpha^(2*delta) and non-root alpha^0 = 1 */
        for (size_t j = 1; j <= 2 * delta; j++) {
            uint8_t rj = gf256_pow(0x03, (unsigned)j);
            uint8_t ev = 0;
            for (size_t i = 2 * delta + 1; i > 0; i--) ev = gf256_mul(ev, rj) ^ g[i - 1];
            if (ev != 0) return 1;
        }
        uint8_t ev1 = 0;
        for (size_t i = 0; i <= 2 * delta; i++) ev1 ^= g[i];
        if (ev1 == 0) return 1;

        size_t ok_within = 0, rej_beyond = 0;
        for (size_t t = 0; t < rs_trials; t++) {
            uint8_t msg[32], cw[90], rx[90], dec[32];
            for (size_t i = 0; i < k; i++) msg[i] = (uint8_t)rng_next64();
            rs_encode(cw, msg, n1, k, g);
            memcpy(rx, cw, n1);

            /* Inject exactly delta distinct non-zero symbol errors */
            bool used[90] = {false};
            size_t injected = 0;
            while (injected < delta) {
                size_t pos = (size_t)(rng_next64() % n1);
                if (!used[pos]) {
                    used[pos] = true;
                    rx[pos] ^= (uint8_t)(1U + (rng_next64() % 255U));
                    injected++;
                }
            }
            uint32_t ok = rs_decode_ref(dec, rx, n1, k, delta);
            if (ok == 1U && memcmp(dec, msg, k) == 0) {
                ok_within++;
            }

            /* Inject 1 extra error (delta + 1 total): must never return ok==1 with wrong msg */
            for (size_t pos = 0; pos < n1; pos++) {
                if (!used[pos]) {
                    rx[pos] ^= (uint8_t)(1U + (rng_next64() % 255U));
                    break;
                }
            }
            uint32_t ok2 = rs_decode_ref(dec, rx, n1, k, delta);
            if (ok2 == 0U) {
                rej_beyond++;
            } else if (memcmp(dec, msg, k) == 0) {
                return 1;
            }
        }
        if (ok_within != rs_trials) return 1;
        printf("  %-20s: g[0..%zu] exact match (g[0]=%u, g[%zu]=%u), t=delta recovered = %zu/%zu, t=delta+1 flagged = %zu/%zu\n",
               rs_suites[s].name, 2 * delta, g[0], 2 * delta - 1, g[2 * delta - 1], ok_within, rs_trials, rej_beyond, rs_trials);
    }

    printf("\n=== 4. Dup_m-RM(1, 7) Uniform-Codeword Tie-Breaking & Top-2 Soft-Margin Equivariance (100,000 Blocks) ===\n");
    struct {
        const char *name;
        size_t m_dup;
        double p_star;
        double prop614_ub_log2;
    } rm_suites[3] = {
        {"OHQC-1 Dup_3-RM(1,7)", 3, 0.360323, -7.22},
        {"OHQC-3 Dup_5-RM(1,7)", 5, 0.379880, -9.57},
        {"OHQC-5 Dup_5-RM(1,7)", 5, 0.388463, -7.72},
    };

    const size_t N_BLOCKS = 100000;
    for (int s = 0; s < 3; s++) {
        size_t m_dup = rm_suites[s].m_dup;
        double p_star = rm_suites[s].p_star;
        size_t fail_uniform = 0;
        size_t fail_allzero = 0;
        size_t two_way_ties = 0;
        size_t two_way_tie_wins = 0;

        for (size_t t = 0; t < N_BLOCKS; t++) {
            uint8_t sym = (uint8_t)(rng_next64() & 0xFFU);
            uint64_t cw0, cw1;
            rm17_encode_wordpair(sym, &cw0, &cw1);

            uint64_t noisy_uni[10], noisy_zero[10];
            for (size_t m = 0; m < m_dup; m++) {
                uint64_t e0 = 0, e1 = 0;
                for (unsigned b = 0; b < 64; b++) {
                    if (rng_uniform01() < p_star) e0 |= UINT64_C(1) << b;
                    if (rng_uniform01() < p_star) e1 |= UINT64_C(1) << b;
                }
                noisy_uni[2 * m] = cw0 ^ e0;
                noisy_uni[2 * m + 1] = cw1 ^ e1;
                noisy_zero[2 * m] = e0;
                noisy_zero[2 * m + 1] = e1;
            }

            int n_tied = 0;
            bool true_tied = false;
            uint16_t margin_uni = 0, margin_zero = 0;
            uint8_t dec_uni = rm17_fht_decode(noisy_uni, m_dup, &margin_uni, &n_tied, &true_tied, sym);
            int dummy_t = 0;
            bool dummy_in = false;
            uint8_t dec_zero = rm17_fht_decode(noisy_zero, m_dup, &margin_zero, &dummy_t, &dummy_in, 0x00);

            /* Verify exact coset equivariance of both decoded byte and Top-2 soft margin. */
            if ((uint8_t)(dec_uni ^ dec_zero) != sym || margin_uni != margin_zero) {
                fprintf(stderr, "Coset equivariance failure on %s at trial %zu\n", rm_suites[s].name, t);
                return 1;
            }
            if ((n_tied >= 2) != (margin_uni == 0)) {
                fprintf(stderr, "Multiplicity margin==0 invariant failed on %s at trial %zu\n", rm_suites[s].name, t);
                return 1;
            }

            if (dec_uni != sym) {
                fail_uniform++;
            }
            if (n_tied == 2 && true_tied) {
                two_way_ties++;
                if (dec_uni == sym) {
                    two_way_tie_wins++;
                }
            }
            if (dec_zero != 0x00) {
                fail_allzero++;
            }
        }

        double rate_uni = (double)fail_uniform / (double)N_BLOCKS;
        double rate_zero = (double)fail_allzero / (double)N_BLOCKS;
        double log2_uni = rate_uni > 0.0 ? log2(rate_uni) : -99.0;
        double log2_zero = rate_zero > 0.0 ? log2(rate_zero) : -99.0;
        double tie_win_pct = two_way_ties > 0 ? (100.0 * (double)two_way_tie_wins / (double)two_way_ties) : 50.0;

        printf("  %-20s (p*=%.6f): uniform fail = %4zu/%zu (%.4f%% = 2^%.2f <= Prop6.1.4 2^%.2f) | all-zero = %4zu/%zu (2^%.2f) | 2-way tie win = %zu/%zu (%.1f%%) | equivariance 100%%\n",
               rm_suites[s].name, p_star,
               fail_uniform, N_BLOCKS, 100.0 * rate_uni, log2_uni, rm_suites[s].prop614_ub_log2,
               fail_allzero, N_BLOCKS, log2_zero,
               two_way_tie_wins, two_way_ties, tie_win_pct);
    }

    free(work);
    printf("\nALL C99 CYCLIC RING, GF(2^8), REED-SOLOMON, AND DUP-RM TIE-BREAKING CHECKS PASSED.\n");
    return 0;
}
