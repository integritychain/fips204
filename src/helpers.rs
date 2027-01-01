use crate::types::{R, T};
use crate::{HALF_Q, Q, ZETA};
use zeroize::Zeroize;

// Some arith routines leverage dilithium https://github.com/PQClean/PQClean/tree/master/crypto_sign


// # Algorithm 43 `BitRev8(m)` on page 44 is not implemented; zetas are pulled from pre-computed
// table `ZETA_TABLE_MONT`, which `reverse_bits()` puts in bit-reversed order; see below (near end)

/// # Macro ensure!()
/// If the condition is not met, return an error Result. Borrowed from the `anyhow` crate.
macro_rules! ensure {
    ($cond:expr, $msg:literal $(,)?) => {
        if !$cond {
            return Err($msg);
        }
    };
}

pub(crate) use ensure; // make available throughout crate


/// Runs `work`, and then overwrites the stack and the registers that it used, also after an error
/// or a panic (FIPS 204 §3.6.3).
///
/// A value that holds a secret is wiped where it lies when it goes out of scope, but the compiler
/// leaves copies elsewhere: where a value was before it was moved, and where a register was saved.
/// So every public function that is given or makes a secret does its work in here, by these rules:
///
/// * It returns what this function returns. A variable in between would leave a copy above the part
///   that is overwritten.
/// * It reads no secret itself: `work` gets the random number generator, not its bytes.
/// * It is not generic. A generic function is compiled with the program that calls it, and in an
///   unoptimized one `work` could use more stack than the optimized wipe overwrites.
///
/// `WORDS` is the number of 8-byte words that an optimized build overwrites; see `wipe_stack()`.
pub(crate) fn wipe_after<const WORDS: usize, T>(work: impl FnOnce() -> T) -> T {
    // Neither is inlined, so that `work` lies below this function, where the wipe reaches. The array
    // keeps it below the first words there too, where the wipe has its own saved registers.
    #[inline(never)]
    fn below<T>(work: impl FnOnce() -> T) -> T {
        let mut gap = [0u64; 32];
        let _ = core::hint::black_box(&mut gap);
        run(work)
    }
    #[inline(never)]
    fn run<T>(work: impl FnOnce() -> T) -> T { work() }

    let _wipe = Wipe::<WORDS>;
    below(work)
}


/// Overwrites the registers, and the stack below the function that holds it, when it is dropped
struct Wipe<const WORDS: usize>;

impl<const WORDS: usize> Drop for Wipe<WORDS> {
    fn drop(&mut self) {
        wipe_registers();
        wipe_stack::<WORDS>();
    }
}


/// Overwrites the registers. Parts of secrets stay in them, and other code can put those in memory:
/// the dynamic linker saves all registers on the stack when a program first calls a function of a
/// shared library, and so does a signal.
#[inline(never)]
pub(crate) fn wipe_registers() {
    // To rotate this many variables takes every register that can hold them. They are read and used
    // one by one, or else the compiler packs several into one register. It runs the first rounds
    // outside of the loop, so there are more.
    macro_rules! rotate {
        ($zero:literal, $first:ident $($next:ident)+) => {
            let mut $first = *core::hint::black_box(&$zero);
            $(let mut $next = *core::hint::black_box(&$zero);)+
            let mut rounds = 8;
            while core::hint::black_box(rounds) > 0 {
                ($first, $($next),+) = ($($next),+, $first);
                rounds -= 1;
            }
            let _ = core::hint::black_box($first);
            $(let _ = core::hint::black_box($next);)+
        };
    }
    rotate!(0f64, a b c d e f g h i j k l m n o p q r s t u v w x y z aa bb cc dd ee ff);
    rotate!(0usize, a b c d e f g h i j k l m n o p q r s t u v w x y z aa bb cc dd ee ff);
    // A multiplication can use a register that the loops above leave out: for small Arm processors it
    // calls a function of the compiler's library
    let zero = core::hint::black_box(0i64);
    let _ = core::hint::black_box(zero.wrapping_mul(zero));
    // On processors with AVX-512, `memcpy` of the C library has registers of its own
    let (zeros, mut copy, len) = ([0u64; 128], [0u64; 128], core::hint::black_box(128));
    copy[..len].copy_from_slice(&core::hint::black_box(&zeros)[..len]);
    let _ = core::hint::black_box(&copy);
}


/// Overwrites the stack below the function that calls it
// An optimized build puts these two arrays, which are never in use together, in the same place. An
// unoptimized build gives every variable its own, so its functions use more stack; for the same
// reason it here overwrites twice as much.
#[inline(never)]
fn wipe_stack<const WORDS: usize>() {
    {
        let mut first = [0u64; WORDS];
        let _ = core::hint::black_box(&mut first);
    }
    let mut second = [0u64; WORDS];
    second.zeroize();
}


/// Ensure all coefficients of polynomial `w` are within -lo to +hi (inclusive)
/// Note, while both range parameters are i32, they should be both non-negative
pub(crate) fn is_in_range(w: &R, lo: i32, hi: i32) -> bool {
    w.0.iter().all(|&e| (e >= -lo) && (e <= hi)) // success is CT, failure vartime
}


/// Partially reduce a signed 32-bit value mod Q ---> `-Q <~ result <~ Q`
// Considering the positive case for `a`, bits 23 and above can be loosely
// viewed as the 'number of Q' contained within `a` (with some rounding-down
// error). So, increment these bits and then subtract off the corresponding
// number of Q. The result is within (better than) -Q < res < Q.
//
// `partial_reduce32()`, `full_reduce32()` and `center_mod()` are given secret coefficients when
// signing. They use wrapping arithmetic so that a release build with overflow checks on has no
// overflow-check branch on those values. Nothing wraps for any input the `debug_assert!`s accept,
// so the results are those of `+`, `-` and `*`. A build with debug assertions is not free of
// such branches: the assertions themselves test the values.
pub(crate) const fn partial_reduce32(a: i32) -> i32 {
    debug_assert!(a.abs() < 2_143_289_344, "partial_reduce32 input");
    let x = a.wrapping_add(1 << 22) >> 23;
    let res = a.wrapping_sub(x.wrapping_mul(Q));
    debug_assert!(res.abs() < Q, "partial_reduce32 output");
    res
}


/// All ones if `x` is negative, else zero.
// The outer `black_box` stops LLVM turning `mask & c` into a select, which some targets compile to
// a branch on `x`. The inner one stops it replacing the shift with a compare where it can bound
// `x`. `black_box` is a hint and not a guarantee; the CHANGELOG names the targets and compilers
// whose compiled code was checked.
#[inline]
pub(crate) fn neg_mask(x: i32) -> i32 { core::hint::black_box(core::hint::black_box(x) >> 31) }


/// Fully reduce a signed 32-bit value: `a mod q` (section 2.3, page 6), in `[0, q)`
// Not `const`: `neg_mask()` uses `black_box`, which is `const` only from Rust 1.86 (MSRV is 1.85).
pub(crate) fn full_reduce32(a: i32) -> i32 {
    debug_assert!(a.abs() < 2_143_289_344, "full_reduce32 input");
    let x = partial_reduce32(a); // puts us within better than -Q to +Q
    let res = x.wrapping_add(neg_mask(x) & Q); // add Q if negative
    debug_assert!(res < Q, "full_reduce32 output");
    res
}


// Note: this is only used on 'fixed' security parameters (not secret values), so as not to impact CT
/// Bit length required to express `x` in bits: `bitlen x` (section 2.3, page 6)
pub(crate) const fn bit_length(x: i32) -> usize { x.ilog2() as usize + 1 }


/// Mod +/- for `α = q`; see definition on page 6.
/// If `α` is a positive integer and `m ∈ Z` or `m ∈ Z_α` , then m mod± α denotes the unique
/// element `m′ ∈ Z` in the range `−⌈α/2⌉ < m′ ≤ ⌊α/2⌋` such that `m` and `m′` are congruent
/// modulo `α`.  'ready to optimize'
pub(crate) fn center_mod(m: i32) -> i32 {
    debug_assert!(m.abs() < 2_143_289_344, "center_mod input"); // for clarity; caught in full_reduce32
    let t = full_reduce32(m);
    let over2 = HALF_Q.wrapping_sub(t); // check if t is larger than Q/2
    let res = t.wrapping_sub(neg_mask(over2) & Q); // sub Q if over2 is negative
    debug_assert_eq!(m.rem_euclid(Q), res.rem_euclid(Q), "center_mod output");
    res
}


/// `center_mod()` of every coefficient, in place
pub(crate) fn center(w: &mut [R]) {
    for row in w {
        for e in &mut row.0 {
            *e = center_mod(*e);
        }
    }
}


/// # Algorithm 48: `MatrixVectorNTT(M̂, v̂)` on page 46.
/// Matrix by vector multiplication: ŵ = M̂ ∘ v̂, times 2^−32; see `inv_ntt()`. The result is added
/// to `w_hat` (see `ntt_into()`), so step 1, ŵ ← 0^k, is the caller's; `expand_a_mul()` calls this
/// once for each element of a row.
///
/// **Input**: `k, ℓ ∈ ℕ` (`K`, `L`), `M̂ ∈ T_q^{k×ℓ}` (`cap_m_hat`), `v̂ ∈ T_q^ℓ` (`v_hat`). <br>
/// **Output**: `ŵ ∈ T_q^k` (`w_hat`), to which the products are added.
#[inline(never)]
pub(crate) fn mat_vec_mul_into<const K: usize, const L: usize>(
    cap_m_hat: &[[T; L]; K], v_hat: &[T; L], w_hat: &mut [T; K],
) {
    // 1: ŵ ← 0^k    ▷ left to the caller: the products are added to `w_hat`
    // 2: for i from 0 to k − 1 do
    for i in 0..K {
        // 3: for j from 0 to ℓ − 1 do
        #[allow(clippy::needless_range_loop)] // clarity
        for j in 0..L {
            // 4: ŵ[i] ← AddNTT(ŵ[i], MultiplyNTT(M̂[i, j], v̂[j]))
            // Algorithms 44 and 45 in one loop: `mont_reduce()` multiplies; the sum is not reduced
            for (n, e) in w_hat[i].0.iter_mut().enumerate() {
                *e += mont_reduce(i64::from(cap_m_hat[i][j].0[n]) * i64::from(v_hat[j].0[n]));
            }
            // 5: end for
        }
        // 6: end for
    }
    // 7: return ŵ (added in place)
}


/// The infinity norm `‖w‖∞` (section 2.3, page 6): the largest absolute value among the centered
/// coefficients of `w`.
// Signing calls this on `z`, `r0` and `c·t0`. Of these only an accepted `z` appears in the
// signature; `r0`, `c·t0` and a rejected `z` are secret. So the absolute value and the maximum
// are taken with masks, not with `.abs()` and `.max()`, which can compile to a branch on a
// coefficient: `.abs()` does, on the sign, when overflow checks are on. The masks come from
// `neg_mask()`, because a plain `>> 31` was also seen to compile to a branch on some targets.
pub(crate) fn infinity_norm<const ROW: usize>(w: &[R; ROW]) -> i32 {
    let mut max = 0i32;
    for row in w {
        for &element in &row.0 {
            // `centered` is within [−Q/2, Q/2], and `abs` and `max` are within [0, Q/2], so
            // neither subtraction can wrap
            let centered = center_mod(element);
            let sign = neg_mask(centered); // all ones if negative
            let abs = (centered ^ sign).wrapping_sub(sign);
            let max_is_less = neg_mask(max.wrapping_sub(abs)); // all ones if max < abs
            max ^= (max ^ abs) & max_is_less;
        }
    }
    max
}


/// # Algorithm 49: `MontgomeryReduce(a)` on page 50.
/// Computes a · 2^{−32} mod q.
///
/// **Input**:  Integer a with −2^{31}·q ≤ a < 2^{31}·q (the corrected range; see below). <br>
/// **Output**: r ≡ a · 2^{−32} mod q, with −q < r < q.
///
/// The result is `(a − t·q) / 2^32` for a `t` in `[−2^31, 2^31)`, so its magnitude is at most
/// `(|a| + 2^31·q) / 2^32`. That is just over `q/2` when `|a|` is far below `2^31·q`, which is
/// what bounds the outputs of `ntt()`. The result is inside `(−q, q)` for every `a` from
/// `−2^31·q − q + 1` to `2^31·q − 1`, the range that the assertions accept; `2^31·q` would give
/// `q`. FIPS 204 includes `2^31·q`, does not say that `t` is signed and bounds the result by `2q`;
/// NIST's list of potential corrections of 31 July 2026 corrects all three, as here.
#[allow(clippy::cast_possible_truncation)] // a as i32, r as i32
pub(crate) const fn mont_reduce(a: i64) -> i32 {
    // 1: QINV ← 58728449    ▷ the inverse of q modulo 2^32
    const QINV: i32 = 58_728_449; // (Q * QINV) % 2**32 = 1
    debug_assert!(a >= -17_996_808_479_301_632, "mont_reduce input (a)");
    debug_assert!(a <= 17_996_808_470_921_215, "mont_reduce input (b)");
    // 2: t ← ((a mod 2^32) · QINV) mod 2^32    ▷ signed, in [−2^31, 2^31)
    let t = (a as i32).wrapping_mul(QINV);
    // 3: r ← (a − t · q)/2^32
    // `a − t·q` is a multiple of 2^32 (FIPS 204, Appendix A), so its upper half is also the
    // difference of the upper halves. Xtensa has no carry flag, and there rustc compiles the
    // borrow of the full subtraction into a branch on whether the lower half of `a` is zero.
    // Elsewhere the full subtraction stays, as x86-64 vectorizes it and the other form is slower.
    #[cfg(not(target_arch = "xtensa"))]
    let r = (a - (t as i64).wrapping_mul(Q as i64)) >> 32;
    #[cfg(target_arch = "xtensa")]
    let r = upper_halves(a, t);
    debug_assert!(r < (Q as i64), "mont_reduce output 1");
    debug_assert!(-(Q as i64) < r, "mont_reduce output 2");
    // 4: return r
    r as i32
}


/// `(a − t·q) / 2^32` for a `t·q` that is congruent to `a` modulo 2^32, from the upper halves
/// alone and in 32 bits, so that nothing needs a borrow
#[cfg(any(test, target_arch = "xtensa"))]
const fn upper_halves(a: i64, t: i32) -> i64 {
    ((a >> 32) as i32).wrapping_sub(((t as i64).wrapping_mul(Q as i64) >> 32) as i32) as i64
}


// ----- The following function only runs at compile time (thus, not CT etc) -----

// The zetas array of FIPS 204 Appendix B (page 51) in Montgomery form, as section 7.5 suggests:
// entry k is ζ^{BitRev8(k)}·2^32 mod q; the loop puts ζ^i at index BitRev8(i), which is the same.
// Entry 0, which Appendix B prints as 0 and Algorithms 41 and 42 never read, is 2^32 mod q here.
#[allow(clippy::cast_possible_truncation, clippy::integer_division_remainder_used)]
const fn gen_zeta_table_mont() -> [i32; 256] {
    let mut result = [0i32; 256];
    let mut x = 1i64;
    let mut i = 0u32;
    while i < 256 {
        result[(i as u8).reverse_bits() as usize] = ((x << 32) % (Q as i64)) as i32;
        x = (x * ZETA as i64) % (Q as i64);
        i += 1;
    }
    result
}


pub(crate) static ZETA_TABLE_MONT: [i32; 256] = gen_zeta_table_mont();


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neg_mask_is_all_ones_exactly_for_negative_inputs() {
        assert_eq!([i32::MIN, -1, 0, i32::MAX].map(neg_mask), [-1, -1, 0, 0]);
    }

    // `inv_ntt()` relies on this for every input it is given: the result is congruent modulo q
    // and strictly inside (−q, q). Checked for every value up to 8·(q−1) in magnitude, well above
    // what any caller passes.
    #[test]
    fn partial_reduce32_on_every_inv_ntt_input() {
        let top = 8 * (Q - 1);
        let mut largest = 0;
        for a in -top..=top {
            let res = partial_reduce32(a);
            assert!(res.abs() < Q && (a - res) % Q == 0, "partial_reduce32({a}) = {res}");
            largest = largest.max(res.abs());
        }
        // about q/2, so the sums in `inv_ntt()` stay near half of what an i32 holds
        assert_eq!(largest, 4_251_641);
        assert_eq!(partial_reduce32(-62_914_560), -4_251_641);
    }

    // `to_bytes()` of a private key passes values in [0, q), and signing also negative ones, so the
    // whole of (−q, q) is checked against m mod± q (section 2.3)
    #[test]
    fn center_mod_centers_every_coefficient() {
        for x in (1 - Q)..Q {
            let canonical = x.rem_euclid(Q);
            let centered = if canonical > Q / 2 { canonical - Q } else { canonical };
            assert_eq!(center_mod(x), centered, "center_mod({x})");
        }
    }

    // The masked loop in `infinity_norm()` against the iterator form it replaced
    #[test]
    fn infinity_norm_matches_the_iterator_maximum() {
        const HALF: i32 = Q / 2;
        fn check(w: &[R; 2]) {
            let expected = w.iter().flat_map(|row| row.0).map(|e| center_mod(e).abs()).max();
            assert_eq!(Some(infinity_norm(w)), expected);
        }
        let filled = |value: i32| [R([value; 256]), R([value; 256])];
        let edges = [0, 1, -1, HALF, -HALF, HALF + 1, -HALF - 1, Q - 1, 1 - Q, Q, -Q];

        for edge in edges {
            // the same value everywhere: zeros, and ties across all 512 positions
            check(&filled(edge));
            // a single nonzero coefficient: first, last, and either side of the row boundary
            for (row, n) in [(0, 0), (0, 255), (1, 0), (1, 255)] {
                let mut w = filled(0);
                w[row].0[n] = edge;
                check(&w);
            }
        }
        // the largest coefficient first, last and at both ends, over smaller values of either sign
        for (largest, rest) in [(HALF, 5), (-HALF, 5), (HALF, -5), (-HALF, -HALF + 1), (7, 7)] {
            for ends in [[true, false], [false, true], [true, true]] {
                let mut w = filled(rest);
                if ends[0] {
                    w[0].0[0] = largest;
                }
                if ends[1] {
                    w[1].0[255] = largest;
                }
                check(&w);
            }
        }
        // pseudo-random coefficients in (−q, q), as callers pass (xorshift64, fixed start)
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        for _ in 0..2_000 {
            let mut w = filled(0);
            for coefficient in w.iter_mut().flat_map(|row| row.0.iter_mut()) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let offset = state % (2 * u64::from(Q.unsigned_abs()) - 1);
                *coefficient = i32::try_from(offset).expect("below 2q") - (Q - 1);
            }
            check(&w);
        }
    }

    // The ends of `mont_reduce()`'s input range, as documented and as asserted: the result is
    // congruent and inside (−q, q)
    #[test]
    fn mont_reduce_at_the_ends_of_its_input_range() {
        let q = i64::from(Q);
        for a in [-(q << 31) - q + 1, -(q << 31), (q << 31) - 1] {
            let r = i64::from(mont_reduce(a));
            assert!(r.abs() < q && (r * (1 << 32) - a) % q == 0, "mont_reduce({a}) = {r}");
        }
    }

    // 2^31·q is outside the range, as its result would be q
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "mont_reduce input (b)")]
    fn mont_reduce_refuses_2_pow_31_q() { let _unused = mont_reduce(i64::from(Q) << 31); }

    // Xtensa builds of `mont_reduce()` take `upper_halves()`, which no other build runs: it must
    // agree with the full subtraction for lower halves spread over all of 2^32, each with the
    // smallest and the largest upper half that the assertions accept
    #[test]
    #[allow(clippy::cast_possible_truncation)] // low as i32
    fn upper_halves_agree_with_the_full_subtraction() {
        let q = i64::from(Q);
        let (min, max) = (-(q << 31) - q + 1, (q << 31) - 1);
        for low in (0..1_i64 << 32).step_by(65_521) {
            let t = (low as i32).wrapping_mul(58_728_449); // as in `mont_reduce()`
            for high in [(min - low).div_euclid(1 << 32) + 1, 0, (max - low).div_euclid(1 << 32)] {
                let a = high * (1 << 32) + low;
                assert_eq!(upper_halves(a, t), i64::from(mont_reduce(a)), "a = {a}");
            }
        }
    }

    #[test]
    fn check_zeta() {
        let val = gen_zeta_table_mont();
        assert_eq!(val[0], 4_193_792);
        assert_eq!(val[1], 25_847);
        assert_eq!(val[2], 5_771_523);
    }
}
