// This file implements functionality from FIPS 204 section 7.4 High-Order and Low-Order Bits and Hints

use crate::helpers::{full_reduce32, neg_mask};
use crate::types::{Zq, R};
use crate::{D, HALF_Q, Q};

// Some arith routines leverage dilithium https://github.com/PQClean/PQClean/tree/master/crypto_sign


/// # Algorithm 35: `Power2Round(r)` on page 40, but applied over all coefficients of a polynomial.
/// Decomposes `r` into `(r1, r0)` such that `r ≡ r1·2^d + r0 mod q`.
///
/// **Input**: `r ∈ Z_q`. <br>
/// **Output**: Integers `(r1, r0)`.
pub(crate) fn power2round(r: &R) -> (R, R) {
    debug_assert!(r.0.iter().all(|e| (0..Q).contains(e)), "power2round input");

    // 1: r⁺ ← r mod q    ▷ nothing to do: the caller passes `r` in [0, q) (`debug_assert!` above)
    // 2: r0 ← r⁺ mod±2^d
    // 3: return ((r⁺ − r0)/2^d, r0)
    // The high part first: (r + 2^(d−1) − 1) >> d is (r⁺ − r0)/2^d, and r0 is the rest of r
    let r1 = R(core::array::from_fn(|n| (r.0[n] + (1 << (D - 1)) - 1) >> D));
    let r0 = R(core::array::from_fn(|n| r.0[n] - (r1.0[n] << D)));
    (r1, r0)
}


/// # Algorithm 36: `Decompose(r)` on page 40.
/// Decomposes `r` into `(r1, r0)` such that `r ≡ r1·(2·γ2) + r0 mod q`.
///
/// If using the 'centered' `r0` yields `r1 = (q - 1)/(2*gamma2)` then the result should
/// be adjusted by setting `r1` to `0`, and subtracting `1` from `r0`. This happens for every
/// `r_plus = r mod q` in `[q - gamma2, q - 1]`; only the first, shown here, gives
/// `r0 = -gamma2`: <br>
/// `        gamma2    r_plus      r0'   r1'        r0     r1` <br>
/// `         95232   8285185   -95231    44    -95232      0` <br>
/// `        261888   8118529  -261887    16   -261888      0` <br>
/// For each `gamma2` and the specific `r mod q` value, `r0'` is `r_plus mod± 2*gamma2`, and
/// `r1'` is `(r_plus - r0') / (2*gamma2)`. Values `(r0,r1)` are the values that must be returned in
/// that case.
///
/// **Input**: `r ∈ Z_q` <br>
/// **Output**: Integers `(r1, r0)`.
pub(crate) fn decompose(gamma2: i32, r: Zq) -> (Zq, Zq) {
    // 1: r⁺ ← r mod q    ▷ `r_plus` below
    // 2: r0 ← r⁺ mod±(2γ2)
    // 3: if r⁺ − r0 = q − 1 then
    // 4: r1 ← 0
    // 5: r0 ← r0 − 1
    // 6: else r1 ← (r⁺ − r0)/(2γ2)
    // 7: end if

    // `r` is secret when signing, so the arithmetic wraps, as in `partial_reduce32()`: a release
    // build with overflow checks on then has no overflow-check branch on it. With `r_plus` in
    // [0, q) nothing below wraps.
    let r_plus = full_reduce32(r);
    let mut r1;
    if gamma2 & (1 << 17) == 0 {
        // ml-dsa-44
        r1 = r_plus.wrapping_add(127) >> 7;
        r1 = r1.wrapping_mul(11275).wrapping_add(1 << 23) >> 24;
        // `r1` is in [0, 44] and 44 becomes 0 (steps 3 and 4). The usual `r1 ^= mask & r1` was
        // seen to compile to a branch on `r1` for x86_64 when overflow checks are on (rustc 1.85
        // and 1.100), so 44 (0x2c) is subtracted under the mask instead.
        r1 = r1.wrapping_sub(0x2c & neg_mask(43_i32.wrapping_sub(r1)));
    } else {
        // ml-dsa-65 and ml-dsa-87
        r1 = r_plus.wrapping_add(127) >> 7;
        r1 = r1.wrapping_mul(1025).wrapping_add(1 << 21) >> 22;
        // `r1` is in [0, 16] and 16 becomes 0 (steps 3 and 4)
        r1 &= 15;
    }

    // r0 from r1: `r_plus − r1·2·gamma2` is the r0 of step 2, unless steps 3 and 4 made `r1` zero:
    // only then is it above q/2 (it is `r_plus` itself), and subtracting q gives r0 − 1 (step 5).
    let r0 = r_plus.wrapping_sub(r1.wrapping_mul(2).wrapping_mul(gamma2));
    let r0 = r0.wrapping_sub(neg_mask(HALF_Q.wrapping_sub(r0)) & Q);

    // Reconstruct/validate outputs
    debug_assert_eq!(r.rem_euclid(Q), (r1 * 2 * gamma2 + r0).rem_euclid(Q), "Alg 36: fails");

    // 8: return (r1, r0)
    (r1, r0)
}


/// # Algorithm 37: `HighBits(r)` on page 40.
/// Returns `r1` from the output of `Decompose(r)`.
///
/// **Input**: `r ∈ Z_q` <br>
/// **Output**: Integer `r1`.
pub(crate) fn high_bits(gamma2: i32, r: Zq) -> Zq {
    //
    // 1: (r1, r0) ← Decompose(r)
    let (r1, _r0) = decompose(gamma2, r);

    // 2: return r1
    r1
}


/// # Algorithm 38: `LowBits(r)` on page 41.
/// Returns `r0` from the output of Decompose (r).
///
/// **Input**: `r ∈ Z_q` <br>
/// **Output**: Integer `r0`.
pub(crate) fn low_bits(gamma2: i32, r: Zq) -> Zq {
    //
    // 1: (r1, r0) ← Decompose(r)
    let (_r1, r0) = decompose(gamma2, r);

    // 2: return r0
    r0
}


/// # Algorithm 39: `MakeHint(z,r)` on page 41.
/// Compute hint bit indicating whether adding `z` to `r` alters the high bits of `r`.
///
/// Input: `z`, `r` ∈ `Z_q` <br>
/// Output: Boolean: the hint bit, 1 or 0
pub(crate) fn make_hint(gamma2: i32, z: Zq, r: Zq) -> i32 {
    //
    // 1: r1 ← HighBits(r)
    let r1 = high_bits(gamma2, r);

    // 2: v1 ← HighBits(r + z)
    // Signing passes `z` in (0, q] and `r` in (−q, q), so the sum does not wrap; see `decompose()`
    let v1 = high_bits(gamma2, r.wrapping_add(z));

    // 3: return [[r1 ≠ v1]]
    // A comparison was seen to compile to a branch for PowerPC, so the bit is computed: `r1 ^ v1` is
    // not negative, so its negation is negative exactly when they differ; see `neg_mask()`.
    neg_mask((r1 ^ v1).wrapping_neg()) & 1
}


/// # Algorithm 40: `UseHint(h,r)` on page 41.
/// Returns the high bits of `r` adjusted according to hint `h`.
///
/// This non-CT function uses public data from the signature; thus
/// does not need to be constant time
///
/// **Input**: Boolean `h` (cast in `Z_q`), `r` ∈ `Z_q` <br>
/// **Output**: `r1 ∈ Z` with `0 ≤ r1 ≤ (q − 1)/(2·γ_2) − 1`. FIPS 204 has `(q − 1)/(2·γ_2)`;
/// NIST's list of potential corrections of 31 July 2026 lowers it by 1, as `w1Encode` needs.
pub(crate) fn use_hint(gamma2: i32, h: Zq, r: Zq) -> Zq {
    //
    // 1: m ← (q − 1)/(2γ2)
    // dissolved into steps 3 and 4 below

    // 2: (r1, r0) ← Decompose(r)
    let (r1, r0) = decompose(gamma2, r);

    // Step 5 here, to simplify later logic
    if h == 0 {
        return r1;
    }

    // 3: if h = 1 and r0 > 0 return (r1 + 1) mod m
    // 4: if h = 1 and r0 ≤ 0 return (r1 − 1) mod m
    if gamma2 & (1 << 17) == 0 {
        // ml-dsa-44; explicit r1 + 1 mod m(44)
        if r0 > 0 {
            if r1 == 43 {
                return 0;
            }
            return r1 + 1;
        } // explicit r1 - 1 mod m(44)
        if r1 == 0 {
            return 43;
        }
        r1 - 1
    } else {
        // ml-dsa-65 and ml-dsa-87; explicit r1 + 1 mod m(16)
        if r0 > 0 {
            return (r1 + 1) & 15;
        } // explicit r1 - 1 mod m(16)
        (r1 - 1) & 15
    }

    // 5: return r1
    // r1 see first 'if' above
}


#[cfg(test)]
mod tests {
    use super::*;

    // gamma2 for ML-DSA-44, and for ML-DSA-65 and ML-DSA-87 (Table 1 on page 15)
    const GAMMA2S: [i32; 2] = [(Q - 1) / 88, (Q - 1) / 32];

    // m mod± α for even α: the m' ≡ m (mod α) with −α/2 < m' ≤ α/2 (section 2.3)
    fn mod_pm(m: i32, alpha: i32) -> i32 {
        let r = m.rem_euclid(alpha);
        if r > alpha / 2 {
            r - alpha
        } else {
            r
        }
    }

    // Algorithm 36, step by step
    fn spec_decompose(gamma2: i32, r: i32) -> (i32, i32) {
        let rp = r.rem_euclid(Q);
        let r0 = mod_pm(rp, 2 * gamma2);
        if rp - r0 == Q - 1 {
            (0, r0 - 1)
        } else {
            ((rp - r0) / (2 * gamma2), r0)
        }
    }

    // Algorithm 40, step by step
    fn spec_use_hint(gamma2: i32, h: i32, r: i32) -> i32 {
        let m = (Q - 1) / (2 * gamma2);
        let (r1, r0) = spec_decompose(gamma2, r);
        if h == 1 && r0 > 0 {
            return (r1 + 1).rem_euclid(m);
        }
        if h == 1 && r0 <= 0 {
            return (r1 - 1).rem_euclid(m);
        }
        r1
    }

    // Every r in [0, q), and r − q as callers pass it after `partial_reduce32()`
    #[test]
    fn decompose_and_use_hint_exhaustive() {
        for gamma2 in GAMMA2S {
            for r in 0..Q {
                let (r1, r0) = spec_decompose(gamma2, r);
                assert_eq!(decompose(gamma2, r), (r1, r0), "Decompose({r}), gamma2 {gamma2}");
                assert_eq!(
                    decompose(gamma2, r - Q),
                    (r1, r0),
                    "Decompose({r} - q), gamma2 {gamma2}"
                );
                assert_eq!(high_bits(gamma2, r), r1, "HighBits({r}), gamma2 {gamma2}");
                assert_eq!(low_bits(gamma2, r), r0, "LowBits({r}), gamma2 {gamma2}");
                for h in 0..=1 {
                    let expected = spec_use_hint(gamma2, h, r);
                    assert_eq!(
                        use_hint(gamma2, h, r),
                        expected,
                        "UseHint({h}, {r}), gamma2 {gamma2}"
                    );
                }
            }
        }
        // Hand-computed values: either side of the step-3 edge q − γ2 for ML-DSA-44, and
        // UseHint(1, r) with r0 = 0, which must step down (r1 − 1) mod m
        assert_eq!(decompose(GAMMA2S[0], 8_285_184), (43, 95_232));
        assert_eq!(decompose(GAMMA2S[0], 8_285_185), (0, -95_232));
        assert_eq!(use_hint(GAMMA2S[0], 1, 0), 43);
        assert_eq!(use_hint(GAMMA2S[1], 1, 0), 15);
    }

    // Algorithm 35 over every r in [0, q): r0 = r mod± 2^d and r1 = (r − r0)/2^d
    #[test]
    fn power2round_exhaustive() {
        for start in (0..Q).step_by(256) {
            let r = R(core::array::from_fn(|n| (start + i32::try_from(n).unwrap()).min(Q - 1)));
            let (r_1, r_0) = power2round(&r);
            for ((&x, &x1), &x0) in r.0.iter().zip(&r_1.0).zip(&r_0.0) {
                let e0 = mod_pm(x, 1 << D);
                assert_eq!((x1, x0), ((x - e0) / (1 << D), e0), "Power2Round({x})");
            }
        }
    }

    // Algorithm 39 around every HighBits bin edge, with z as given and as Q + z (signing
    // passes Q − c·t0)
    #[test]
    fn make_hint_bin_edges() {
        for gamma2 in GAMMA2S {
            for k in 0..(Q - 1) / (2 * gamma2) {
                let edge = k * 2 * gamma2 + gamma2; // r0 = γ2, the top of bin k
                for r in edge - 2..=edge + 2 {
                    for z in -2..=2 {
                        let expected =
                            spec_decompose(gamma2, r).0 != spec_decompose(gamma2, r + z).0;
                        let expected = i32::from(expected);
                        assert_eq!(make_hint(gamma2, z, r), expected, "MakeHint({z}, {r})");
                        assert_eq!(make_hint(gamma2, Q + z, r), expected, "MakeHint(q + {z}, {r})");
                    }
                }
            }
        }
    }
}
