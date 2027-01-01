// This file implements functionality from FIPS 204 section 7.5 `NTT` and `NTT−1`

use crate::helpers::{full_reduce32, mont_reduce, partial_reduce32, ZETA_TABLE_MONT};
use crate::types::{R, R0, T, T0};
use crate::Q;


/// # Algorithm 41 NTT(w) on page 43.
/// Computes the Number-Theoretic Transform. An inner loop over `w/w_hat` has
/// been refactored into this function, so it processes an array of elements.
///
/// **Input**: polynomial `w(X) = ∑_{j=0}^{255} w_j X^j ∈ R_q` <br>
/// **Output**: `ŵ = (ŵ[0], ... , ŵ[255]) ∈ T_q` (`w_hat`)
///
/// The output is not reduced. Each of the 8 layers adds or subtracts one `mont_reduce()` result,
/// so by the bound given there an input of magnitude at most `q − 1` (the largest any caller
/// passes: `t1·2^d`) gives outputs of magnitude at most `42_263_617`. The product of two outputs
/// is then far inside what `mont_reduce()` accepts, so they are multiplied as they are.
pub(crate) fn ntt<const KL: usize>(w: &[R; KL]) -> [T; KL] {
    let mut w_hat = [T0; KL];
    ntt_into(w, &mut w_hat);
    w_hat
}


/// As `ntt()`, with the output written in place. Signing uses this for its secrets: an array that is
/// returned, or built by `from_fn()`, can leave a copy on the stack until `wipe_after()` overwrites
/// it. It is not inlined: with a copy of it in each caller, signing is no faster.
#[inline(never)]
pub(crate) fn ntt_into<const KL: usize>(w: &[R; KL], w_hat: &mut [T; KL]) {
    // 1: for j from 0 to 255 do
    // 2: ŵ[j] ← w_j
    // 3: end for
    // Form required by formal verification: an index, not `zip()`
    for (k, out) in w_hat.iter_mut().enumerate() {
        out.0 = w[k].0;
    }

    // for each element of w_hat
    for w_poly in w_hat {
        //
        // 4: m ← 0
        let mut m = 0;

        // 5: len ← 128
        let mut len = 128;

        // 6: while len ≥ 1 do
        while len >= 1 {
            //
            // 7: start ← 0
            let mut start = 0;

            // 8: while start < 256 do
            while start < 256 {
                //
                // 9: m ← m + 1
                m += 1;

                // 10: z ← zetas[m]    ▷ z ← ζ^{BitRev8(m)} mod q
                // `zeta` is z in Montgomery form, z·2^32 mod q (section 7.5, Appendix A); step 12's
                // `mont_reduce()` takes the 2^32 out, so t is congruent modulo q, inside (−q, q)
                let zeta = i64::from(ZETA_TABLE_MONT[m]);

                // 11: for j from start to start + len − 1 do
                for j in start..(start + len) {
                    //
                    // 12: t ← (z · ŵ[j + len]) mod q
                    let t = mont_reduce(zeta * i64::from(w_poly.0[j + len]));

                    // 13: ŵ[j + len] ← (ŵ[j] − t) mod q    ▷ not reduced; see `ntt()`
                    w_poly.0[j + len] = w_poly.0[j] - t;

                    // 14: ŵ[j] ← (ŵ[j] + t) mod q    ▷ not reduced
                    w_poly.0[j] += t;

                    // 15: end for
                }

                // 16: start ← start + 2 · len
                start += 2 * len;

                // 17: end while
            }

            // 18: len ← ⌊len/2⌋
            len >>= 1;

            // 19: end while
        }

        // end for each element of w_hat
    }

    // 20: return ŵ (written in place)
}


/// # Algorithm 42 NTT−1 (`ŵ`) on page 44.
/// Computes the inverse of the Number-Theoretic Transform, times 2^32. An inner loop over
/// `w/w_hat` has been refactored into this function, so it processes an array of elements.
///
/// The factor 2^32 cancels the 2^−32 that `mont_reduce()` puts into each product in `T_q`. For a
/// transform that has not been multiplied there is `undo_ntt()`.
///
/// **Input**: `ŵ` = `(ŵ[0], . . . , ŵ[255]) ∈ T_q` (`w_hat`) <br>
/// **Output**: polynomial `2^32·w(X) = 2^32·∑_{j=0}^{255} w_j X^j ∈ R_q`, coefficients in `[0, q)`
///
/// The input need not be reduced: callers pass sums of up to `L + 1` Montgomery products, about
/// `4·q` in magnitude for ML-DSA-87, or an output of `ntt()`, up to about `5·q`. Each coefficient
/// is first brought into `(−q, q)`, because the sum leg of the butterfly (step 13) is never reduced
/// and can double in each of the 8 layers. From `(−q, q)`, no addition or subtraction exceeds
/// `256·(q−1) = 2_145_386_496`, which fits in an `i32`.
pub(crate) fn inv_ntt<const KL: usize>(w_hat: &[T; KL]) -> [R; KL] {
    let mut w_out = [R0; KL];
    inv_ntt_into(w_hat, &mut w_out);
    w_out
}


/// As `inv_ntt()`, with the output written in place; see `ntt_into()`.
#[inline(never)]
pub(crate) fn inv_ntt_into<const KL: usize>(w_hat: &[T; KL], w_out: &mut [R; KL]) {
    //
    // f·2^64 mod q, for step 23: 2^32 for the output, and 2^32 that its `mont_reduce()` takes out
    #[allow(clippy::cast_possible_truncation, clippy::integer_division_remainder_used)]
    const F_MONT: i64 = ((1 << 64) % (Q as i128) * 8_347_681 % (Q as i128)) as i64;
    // The bound above: 256 inputs of magnitude at most q − 1 sum to an `i32`
    const _: () = assert!(256 * (Q as i64 - 1) <= i32::MAX as i64);
    //
    // 1: for j from 0 to 255 do
    // 2: w_j ← ŵ[j]    ▷ reduced into (−q, q), which leaves it congruent modulo q
    // 3: end for
    // Form required by formal verification: an index, not `zip()`
    for (k, out) in w_out.iter_mut().enumerate() {
        for (j, w_j) in out.0.iter_mut().enumerate() {
            *w_j = partial_reduce32(w_hat[k].0[j]);
        }
    }

    // for each element of w_out
    for w_poly in w_out {
        //
        // 4: m ← 256
        let mut m = 256;

        // 5: len ← 1
        let mut len = 1;

        // 6: while len < 256 do
        while len < 256 {
            //
            // 7: start ← 0
            let mut start = 0;

            // 8: while start < 256 do
            while start < 256 {
                //
                // 9: m ← m − 1
                m -= 1;

                // 10: z ← −zetas[m]    ▷ z ← −ζ^{BitRev8(m)} mod q
                // `zeta` is z in Montgomery form, as in `ntt_into()`, left in (−q, 0)
                let zeta = -ZETA_TABLE_MONT[m];

                // 11: for j from start to start + len − 1 do
                for j in start..(start + len) {
                    //
                    // 12: t ← w_j
                    let t = w_poly.0[j];

                    // 13: w_j ← (t + w_{j+len}) mod q    ▷ not reduced; see `inv_ntt()`
                    w_poly.0[j] = t + w_poly.0[j + len];

                    // 14: w_{j+len} ← (t − w_{j+len}) mod q    ▷ not reduced
                    w_poly.0[j + len] = t - w_poly.0[j + len];

                    // 15: w_{j+len} ← (z · w_{j+len}) mod q    ▷ congruent, inside (−q, q)
                    w_poly.0[j + len] = mont_reduce(i64::from(zeta) * i64::from(w_poly.0[j + len]));

                    // 16: end for
                }

                // 17: start ← start + 2 · len
                start += 2 * len;

                // 18: end while
            }

            // 19: len ← 2 · len
            len <<= 1;

            // 20: end while
        }

        // 21: f ← 8347681          ▷ f = 256^{−1} mod q
        // 22: for j from 0 to 255 do
        // 23: w_j ← (f · w_j) mod q    ▷ with `F_MONT` for f; reduced into [0, q)
        for w_j in &mut w_poly.0 {
            *w_j = full_reduce32(mont_reduce(F_MONT * i64::from(*w_j)));
        }

        // 24: end for
    }

    // 25: return w (written in place)
}


/// The polynomials that `ntt()` made `w_hat` from, with coefficients in `[0, q)`: Algorithm 42 as
/// the standard has it. No product has put a 2^−32 into `w_hat`, so the factor 2^32 of
/// `inv_ntt()` is taken out by `mont_reduce()`.
pub(crate) fn undo_ntt<const KL: usize>(w_hat: &[T; KL], w_out: &mut [R; KL]) {
    inv_ntt_into(w_hat, w_out);
    for w_poly in w_out {
        for e in &mut w_poly.0 {
            *e = full_reduce32(mont_reduce(i64::from(*e)));
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::ZETA;

    // The largest magnitude these tests pass to `inv_ntt()`: well above what any caller can, and
    // the range over which helpers.rs checks `partial_reduce32()` exhaustively
    const TOP: i32 = 8 * (Q - 1);

    // base^exp mod q
    fn pow_mod(base: i64, mut exp: u32) -> i64 {
        let (mut result, mut square) = (1, base.rem_euclid(i64::from(Q)));
        while exp > 0 {
            if exp & 1 == 1 {
                result = result * square % i64::from(Q);
            }
            square = square * square % i64::from(Q);
            exp >>= 1;
        }
        result
    }

    // Algorithm 42's result, times 2^32, from the definition of the transform rather than its
    // butterflies. Equation (7.1) has NTT(w) = (w(ζ_0), …, w(ζ_255)) with ζ_i = ζ^(2·BitRev8(i)+1)
    // mod q, as NIST's list of potential corrections reads it (the standard prints a stray w(…)).
    // These are the 256 roots of X^256 + 1: `root` below is ζ_i, which is ζ^BitRev8(128 + ⌊i/2⌋)
    // for even i and its negative for odd i. So w_j = 256^−1 · ∑_i ŵ[i] · ζ_i^−j.
    // Each step is reduced modulo q in an i64, so nothing here can overflow.
    fn reference_inv_ntt(w_hat: &[i32; 256]) -> [i32; 256] {
        let q = i64::from(Q);
        let mut w = [0i64; 256];
        for (i, &w_hat_i) in w_hat.iter().enumerate() {
            let bit_rev = u8::try_from(128 + i / 2).expect("at most 255").reverse_bits();
            let zeta_i = pow_mod(i64::from(ZETA), u32::from(bit_rev));
            let root = if i % 2 == 0 { zeta_i } else { q - zeta_i };
            let root_inv = pow_mod(root, 511); // as root^512 = 1
            let mut power = 1; // root^−j
            for w_j in &mut w {
                *w_j = (*w_j + i64::from(w_hat_i).rem_euclid(q) * power) % q;
                power = power * root_inv % q;
            }
        }
        let f = pow_mod(256, (Q - 2).unsigned_abs()); // 256^−1, by Fermat's little theorem
        let f = f * ((1 << 32) % q) % q;
        core::array::from_fn(|j| i32::try_from(w[j] * f % q).expect("below q"))
    }

    // Signs that keep the unreduced sum leg growing: all the same, and alternating in blocks of
    // each butterfly length (1, 2, …, 128), each starting with either sign
    fn sign_patterns() -> [[i32; 256]; 18] {
        core::array::from_fn(|p| {
            let first = if p % 2 == 0 { 1 } else { -1 };
            core::array::from_fn(|i| match p / 2 {
                0 => first,
                b if (i >> (b - 1)) % 2 == 0 => first,
                _ => -first,
            })
        })
    }

    // Inputs larger than any caller passes, with the signs that maximize the sums. An i32 that
    // wrapped in `inv_ntt()` would give a different result modulo q, so this also holds where
    // overflow checks are off.
    #[test]
    fn inv_ntt_matches_its_definition_on_unreduced_inputs() {
        // q − 1; about the most verification passes (ML-DSA-87); the input in [−TOP, TOP] that
        // `partial_reduce32()` leaves largest; and TOP
        for magnitude in [Q - 1, 4 * (Q - 1), 62_914_560, TOP] {
            for signs in sign_patterns() {
                let input: [i32; 256] = core::array::from_fn(|i| signs[i] * magnitude);
                assert_eq!(inv_ntt(&[T(input)])[0].0, reference_inv_ntt(&input));
            }
        }
        // Pseudo-random inputs across [−TOP, TOP] (xorshift64, fixed start)
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        for _ in 0..200 {
            let input: [i32; 256] = core::array::from_fn(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let offset = state % (2 * u64::from(TOP.unsigned_abs()) + 1);
                i32::try_from(offset).expect("at most 2·TOP") - TOP
            });
            assert_eq!(inv_ntt(&[T(input)])[0].0, reference_inv_ntt(&input));
        }
    }

    // The output bound in `ntt()`'s comment. The first part redoes its arithmetic: from q − 1, each
    // layer adds one `mont_reduce()` result of a product with a zeta below q, and `mont_reduce()`
    // must accept the product of two outputs. That part cannot see a change to `ntt()`, so the
    // second part runs `ntt()` on the largest inputs and holds its outputs to the bound.
    #[test]
    fn ntt_output_bound_fits_mont_reduce() {
        let (q, zeta_max) = (i64::from(Q), i64::from(Q - 1));
        let mut bound = q - 1;
        for _layer in 0..8 {
            bound += (zeta_max * bound + (1 << 31) * q) >> 32; // see `mont_reduce()`
        }
        assert_eq!(bound, 42_263_617);
        assert!(bound * bound <= i64::from(i32::MAX) * q);

        for signs in sign_patterns() {
            let input: [i32; 256] = core::array::from_fn(|i| signs[i] * (Q - 1));
            assert!(ntt(&[R(input)])[0].0.iter().all(|&w_hat| i64::from(w_hat).abs() <= bound));
        }
    }

    // The range argument in `inv_ntt()`'s comment, followed through a copy of its loops: from
    // inputs of magnitude at most q − 1, every sum and difference fits in an i32, and every
    // product given to `mont_reduce()` is one that function accepts. This checks the argument,
    // not the code; `inv_ntt_matches_its_definition_on_unreduced_inputs()` checks the code.
    #[test]
    fn inv_ntt_magnitudes_stay_in_range() {
        let (q, zeta_max) = (i64::from(Q), i64::from(Q - 1));
        let mont_reduce_max = i64::from(i32::MAX) * q;
        assert!(ZETA_TABLE_MONT.iter().all(|zeta| (0..Q).contains(zeta)));
        let mut bound = [q - 1; 256]; // after `partial_reduce32()`
        let mut len = 1;
        while len < 256 {
            let mut start = 0;
            while start < 256 {
                for j in start..(start + len) {
                    let sum = bound[j] + bound[j + len]; // steps 13 and 14, whatever the signs
                    assert!(sum <= i64::from(i32::MAX), "layer {len}: i32 overflow");
                    assert!(zeta_max * sum <= mont_reduce_max, "layer {len}: step 15");
                    bound[j] = sum;
                    bound[j + len] = q - 1; // a `mont_reduce()` result
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        assert_eq!(bound[0], 256 * (q - 1));
        assert!(bound.iter().all(|&b| zeta_max * b <= mont_reduce_max), "step 23, as f < q");
    }
}
