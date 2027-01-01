// This file implements functionality from FIPS 204 section 7.3 Pseudorandom Sampling
// and the functions H and G of section 3.7 Use of Symmetric Cryptography
// The loops of Algorithms 29 to 31 have no limit, as Appendix C (page 52) recommends.

use crate::conversion::{bit_unpack, coeff_from_half_byte, coeff_from_three_bytes};
use crate::helpers::{bit_length, is_in_range, mat_vec_mul_into};
use crate::types::{R, R0, T, T0};
use core::mem::needs_drop;
use sha3::digest::core_api::{Buffer, ExtendableOutputCore, UpdateCore, XofReaderCore};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake256, Shake256Core, Shake256ReaderCore};
use zeroize::{Zeroize, Zeroizing};

// sha3 0.10 wipes a Keccak state on drop only with its `zeroize` feature (Cargo.toml). Without it
// the state has no drop code, and this does not compile.
const _: () = assert!(needs_drop::<Shake256Core>() && needs_drop::<Shake256ReaderCore>());


/// Absorbs each slice of `v` into `hasher`, in order.
// Form required by formal verification: `impl AsRef<[u8]>`, not `&[u8]`
fn absorb(hasher: &mut impl Update, v: &[impl AsRef<[u8]>]) {
    for b in v {
        hasher.update(b.as_ref());
    }
}


/// # Function `H(str,ℓ)` of section 3.7 item 1 on page 14.
/// Takes a reference to a list of byte-slice references and runs them through Shake256.
/// Returns a xof reader for extracting extendable output.
/// Also `H.Init` and `H.Absorb` (items 3 and 5); the reader's `read()` is `H.Squeeze` (item 7).
pub(crate) fn h256_xof(v: &[&[u8]]) -> impl XofReader {
    let mut hasher = Shake256::default();
    absorb(&mut hasher, v);
    hasher.finalize_xof()
}


/// As `h256_xof()`, over the slices of `v` and then those of `w`, as one input. Used for the
/// message representative, where the message may be given in parts.
pub(crate) fn h256_xof_two(v: &[&[u8]], w: &[&[u8]]) -> impl XofReader {
    let mut hasher = Shake256::default();
    absorb(&mut hasher, v);
    absorb(&mut hasher, w);
    hasher.finalize_xof()
}


/// SHAKE256 over the concatenation of `inputs`, squeezed into `out`, for the uses of H with secret
/// output: ρ′ and K from ξ in key generation, ρ″ from K and rnd in signing, and the mask y from ρ″
/// in `ExpandMask`. As in `fips203`, it absorbs through the `core_api`, with no wrapper to move or
/// copy, so that the block buffer (which keeps the unprocessed tail of the input) and each squeezed
/// block can be wiped (FIPS 204 §3.6.3). The Keccak state is wiped on drop by the sha3 `zeroize`
/// feature, and the copies that sha3 makes on the stack are overwritten by `wipe_after()`.
// Form required by formal verification: `[&[u8]; 3]`, not `&[&[u8]]`
pub(crate) fn shake256_wiped(inputs: [&[u8]; 3], out: &mut [u8]) {
    let mut core = Shake256Core::default();
    let mut buffer = Buffer::<Shake256Core>::default();
    for i in inputs {
        buffer.digest_blocks(i, |blocks| core.update_blocks(blocks));
    }
    let mut reader = core.finalize_xof_core(&mut buffer);
    buffer.pad_with_zeros().as_mut_slice().zeroize();
    for chunk in out.chunks_mut(136) {
        let mut block = reader.read_block();
        chunk.copy_from_slice(&block[..chunk.len()]);
        block.as_mut_slice().zeroize();
    }
}


/// # Function `G(str,ℓ)` of section 3.7 item 2 on page 14.
/// Takes a reference to a list of byte-slice references and runs them through Shake128.
/// Returns a xof reader for extracting extendable output.
/// Also `G.Init` and `G.Absorb` (items 4 and 6); the reader's `read()` is `G.Squeeze` (item 8).
pub(crate) fn g128_xof(v: &[&[u8]]) -> impl XofReader {
    let mut hasher = Shake128::default();
    absorb(&mut hasher, v);
    hasher.finalize_xof()
}


/// # Algorithm 29: `SampleInBall(ρ)` on page 36.
/// Samples a polynomial `c ∈ R` with coefficients from `{−1, 0, 1}` and Hamming
/// weight `τ ≤ 64`.
///
/// This function is used during signing, but only operates on the commitment hash `c_tilde`,
/// so need not be constant-time in normal operation: it is published, or, for a rejected attempt,
/// not used again. To support constant-time `dudect` measurements through the
/// `dudect_keygen_sign_with_rng()` function exposed when the `dudect` feature is enabled, the
/// CTEST value would be set to `true` to effectively bypass some of the loop decisions.
///
/// **Input**: A seed `ρ ∈ 𝔹^{λ/4}` <br>
/// **Output**: A polynomial `c` in `R`.
pub(crate) fn sample_in_ball<const CTEST: bool>(tau: i32, rho: &[u8]) -> R {
    let tau = usize::try_from(tau).expect("Alg 29: try_from fail");

    // 1: c ← 0
    let mut c = R0;

    // 2: ctx ← H.Init()
    // 3: ctx ← H.Absorb(ctx, 𝜌)
    let mut h_ctx = h256_xof(&[rho]); // init and absorb

    // 4: (ctx, 𝑠) ← H.Squeeze(ctx, 8)
    // 5: h ← BytesToBits(s)    ▷ h is a bit string of length 64
    let mut h = [0u8; 8];
    h_ctx.read(&mut h); // Save the first 8 bytes for step 12

    // 6: for 𝑖 from 256 − 𝜏 to 255 do
    for i in (256 - tau)..=255 {
        //
        // 7: (ctx, 𝑗) ← H.Squeeze(ctx, 1)
        let mut j = [i.to_le_bytes()[0]]; // remove timing variability
        if !CTEST {
            h_ctx.read(&mut j);
        }

        // 8: while 𝑗 > 𝑖 do
        while usize::from(j[0]) > i {
            //
            // 9: (ctx, 𝑗) ← H.Squeeze(ctx, 1)
            h_ctx.read(&mut j);

            // 10: end while
        }

        // 11: c_i ← c_j
        c.0[i] = c.0[usize::from(j[0])];

        // 12: c_j ← (−1)^{h[i+τ−256]}
        // `h` holds the bytes of step 4; bit n of step 5's bit string is bit n mod 8 of `h[n / 8]`
        let index = i + tau - 256;
        let bite = h[index >> 3];
        let shifted = bite >> (index & 0x07);
        c.0[usize::from(j[0])] = 1 - 2 * i32::from(shifted & 0x01);

        // 13: end for
    }

    // slightly redundant, but fuzz target
    debug_assert!(
        c.0.iter().map(|&e| usize::from(e != 0)).sum::<usize>() == tau,
        "Alg 29: bad hamming weight (a)"
    );
    debug_assert!(
        c.0.iter().map(|&e| e & 1).sum::<i32>() == tau.try_into().expect("cannot fail"),
        "Alg 29: bad hamming weight (b)"
    );

    // 14: return c
    c
}


/// # Algorithm 30: `RejNTTPoly(ρ)` on page 37.
/// Samples a polynomial ∈ `T_q`.
///
/// The `CTEST` generic is only passed through to the `coeff_from_three_bytes()` leaf function
/// such that this logic becomes constant-time.
///
/// **Input**: A seed `ρ ∈ 𝔹^{34}`.<br>
/// **Output**: An element `â ∈ T_q` (`a_hat`), written in place.
// Form required by formal verification: `[&[u8]; 3]`, not `&[&[u8]]`
pub(crate) fn rej_ntt_poly<const CTEST: bool>(rhos: [&[u8]; 3], a_hat: &mut T) {
    debug_assert_eq!(rhos.iter().map(|&i| i.len()).sum::<usize>(), 34, "Alg 30: bad rho size");

    // 1: j ← 0
    let mut j = 0;

    // 2: ctx ← G.Init()
    // 3: ctx ← G.Absorb(ctx, ρ)    ▷ `rhos` holds the seed in three parts, absorbed in order
    let mut xof = g128_xof(&rhos);

    // 4: while j < 256 do
    while j < 256 {
        //
        // 5: (ctx, 𝑠) ← G.Squeeze(ctx, 3)
        // 6: â[j] ← CoeffFromThreeBytes(s[0], s[1], s[2])
        let mut h5 = [0u8; 3];
        xof.read(&mut h5);
        let a_hat_j = coeff_from_three_bytes::<CTEST>(h5); // gets a result

        // 7: if â[j] ≠ ⊥ then
        if let Ok(res) = a_hat_j {
            a_hat.0[j] = res; // Good result, save it and carry on

            // 8: j ← j + 1
            j += 1;

            // 9: end if
        }

        // 10: end while
    }

    // 11: return â (written in place)
}


/// # Algorithm 31 RejBoundedPoly(ρ) on page 37.
/// Samples an element `a ∈ R` with coefficients in `[−η, η]` computed via rejection
/// sampling from `ρ`.
///
/// The `CTEST` generic is only passed through to the `coeff_from_half_byte()` leaf function such
/// that this logic becomes constant-time.
///
/// **Input**: A seed `ρ ∈ 𝔹^{66}`. <br>
/// **Output**: A polynomial `a ∈ R`, written in place.
///
/// `ρ` holds the secret ρ′, so this squeezes as `shake256_wiped()` does, wiping the block buffer
/// and each squeezed block (FIPS 204 §3.6.3).
// Form required by formal verification: `[&[u8]; 3]`, not `&[&[u8]]`
pub(crate) fn rej_bounded_poly<const CTEST: bool>(eta: i32, rhos: [&[u8]; 3], a: &mut R) {
    debug_assert_eq!(rhos.iter().map(|&i| i.len()).sum::<usize>(), 66, "Alg 31: bad rho size");

    // 1: j ← 0
    let mut j = 0;

    // 2: ctx ← H.Init()
    // 3: ctx ← H.Absorb(ctx, ρ)    ▷ `rhos` holds the seed in three parts, absorbed in order
    let mut core = Shake256Core::default();
    let mut buffer = Buffer::<Shake256Core>::default();
    for r in rhos {
        buffer.digest_blocks(r, |blocks| core.update_blocks(blocks));
    }
    let mut reader = core.finalize_xof_core(&mut buffer);
    buffer.pad_with_zeros().as_mut_slice().zeroize();
    let mut block = reader.read_block();
    let mut pos = 0;

    // 4: while j < 256 do
    while j < 256 {
        //
        // 5: z ← H.Squeeze(ctx, 1)    ▷ the next byte of `block`, squeezed 136 bytes at a time
        if pos == block.len() {
            block.as_mut_slice().zeroize();
            block = reader.read_block();
            pos = 0;
        }
        let z = block[pos];
        pos += 1;

        // 6: z0 ← CoeffFromHalfByte(z mod 16)
        let z0 = coeff_from_half_byte::<CTEST>(eta, z & 0x0f);

        // 7: z1 ← CoeffFromHalfByte(⌊z/16⌋)
        let z1 = coeff_from_half_byte::<CTEST>(eta, z >> 4);

        // 8: if z0 ≠ ⊥ then
        if let Ok(z0) = z0 {
            //
            // 9: a_j ← z0
            a.0[j] = z0;

            // 10: j ← j + 1
            j += 1;

            // 11: end if
        }

        // 12: if z1 ≠ ⊥ and j < 256 then
        if let Ok(z1) = z1 {
            if j < 256 {
                //
                // 13: a_j ← z1
                a.0[j] = z1;

                // 14: j ← j + 1
                j += 1;

                // 15: end if
            }
        }

        // 16: end while
    }
    block.as_mut_slice().zeroize();

    // 17: return a (written in place)
}


/// # Algorithm 32 ExpandA(ρ) on page 38.
/// Samples a k × ℓ matrix `Â` (`cap_a_hat`) of elements of `T_q`.
///
/// The `CTEST` generic is only passed through to the `rej_ntt_poly()` leaf function
/// such that this logic becomes constant-time.
///
/// **Input**: `ρ ∈ 𝔹^{32}`. <br>
/// **Output**: Matrix `Â ∈ (T_q)^{k×ℓ}`, written in place to save stack
#[allow(clippy::cast_possible_truncation)] // s and r as u8
pub(crate) fn expand_a<const CTEST: bool, const K: usize, const L: usize>(
    rho: &[u8; 32], cap_a_hat: &mut [[T; L]; K],
) {
    // 1: for r from 0 to k − 1 do
    // 2:   for s from 0 to ℓ − 1 do
    // 3:     ρ′ ← ρ || IntegerToBytes(s, 1) || IntegerToBytes(r, 1)
    // 4:     Â[r,s] ← RejNTTPoly(ρ′)    ▷ seed ρ′ depends on s and r
    // 5:   end for
    // 6: end for
    // 7: return Â (written in place)

    for (r, row) in cap_a_hat.iter_mut().enumerate() {
        for (s, a_hat) in row.iter_mut().enumerate() {
            rej_ntt_poly::<CTEST>([&rho[..], &[s as u8], &[r as u8]], a_hat);
        }
    }
}


/// Adds row `r` of `Â ∘ u_hat`, for `Â ← ExpandA(ρ)`, to `w_hat`, as `mat_vec_mul_into()` does. The
/// matrix is sampled one element at a time, so that it is never on the stack as a whole.
#[allow(clippy::cast_possible_truncation)] // s and r as u8
pub(crate) fn expand_a_mul<const CTEST: bool, const L: usize>(
    rho: &[u8; 32], r: usize, u_hat: &[T; L], w_hat: &mut [T; 1],
) {
    let mut a_hat = [[T0]];
    for (s, u) in u_hat.iter().enumerate() {
        //
        // Â[r,s] ← RejNTTPoly(ρ′), as in steps 3 and 4 of Algorithm 32
        rej_ntt_poly::<CTEST>([&rho[..], &[s as u8], &[r as u8]], &mut a_hat[0][0]);
        mat_vec_mul_into(&a_hat, core::array::from_ref(u), w_hat);
    }
}


/// # Algorithm 33: `ExpandS(ρ)` on page 38.
/// Samples vectors `s1 ∈ R^ℓ` and `s2 ∈ R^k`, each with coefficients in
/// the interval `[−η, η]`.
///
/// The `CTEST` generic is only passed through to the `rej_bounded_poly()` leaf function
/// such that this logic becomes constant-time.
///
/// **Input**: `ρ ∈ 𝔹^{64}` <br>
/// **Output**: Vectors `s1`, `s2` of polynomials in `R`.
#[allow(clippy::cast_possible_truncation, clippy::needless_range_loop)] // r as u8; clarity
pub(crate) fn expand_s<const CTEST: bool, const K: usize, const L: usize>(
    eta: i32, rho: &[u8; 64], s1: &mut [R; L], s2: &mut [R; K],
) {
    //
    // 1: for r from 0 to ℓ − 1 do
    // 2: s1[r] ← RejBoundedPoly(ρ || IntegerToBytes(r, 2))
    // 3: end for
    // In both loops IntegerToBytes(n, 2) is the byte n and a zero byte, as n < k + ℓ ≤ 15
    // Form required by formal verification: an index, not `iter_mut()`
    for r in 0..L {
        rej_bounded_poly::<CTEST>(eta, [rho, &[r as u8], &[0]], &mut s1[r]);
    }

    // 4: for r from 0 to k − 1 do
    // 5: s2[r] ← RejBoundedPoly(ρ || IntegerToBytes(r + ℓ, 2))
    // 6: end for
    for r in 0..K {
        rej_bounded_poly::<CTEST>(eta, [rho, &[(r + L) as u8], &[0]], &mut s2[r]);
    }

    // 7: return (s_1 , s_2) (written in place)
    debug_assert!(s1.iter().all(|r| is_in_range(r, eta, eta)), "Alg 33: s1 out of range");
    debug_assert!(s2.iter().all(|r| is_in_range(r, eta, eta)), "Alg 33: s2 out of range");
}


/// # Algorithm 34: `ExpandMask(ρ,μ)` on page 38.
/// Samples a vector `y ∈ R^ℓ` such that each polynomial `y[r]` has coefficients
/// between `−γ_1 + 1` and `γ_1`. This function is not exposed to untrusted input.
///
/// **Input**: A seed `ρ ∈ 𝔹^{64}` and a non-negative integer `μ`. <br>
/// **Output**: Vector `y ∈ R^ℓ`.
pub(crate) fn expand_mask<const L: usize>(gamma1: i32, rho: &[u8; 64], mu: u16, y: &mut [R; L]) {
    let mut v = Zeroizing::new([0u8; 32 * 20]); // leaving a few bytes on the table

    // 1: c ← 1 + bitlen (γ_1 − 1)    ▷ γ_1 is always a power of 2
    let c = 1 + bit_length(gamma1 - 1); // c will either be 18 or 20
    debug_assert!((c == 18) || (c == 20), "Alg 34: illegal c");

    // 2: for r from 0 to ℓ − 1 do
    for r in 0..u16::try_from(L).expect("Alg 34: try_from1 fail") {
        //
        // 3: ρ′ ← ρ || IntegerToBytes(μ + r, 2)
        let n = mu + r; // This will perform overflow check in debug, which removes need for above assert

        // 4: v ← H(ρ′, 32c)    ▷ seed depends on μ + r
        // ρ′ and v are secret (FIPS 204 §3.6.3)
        shake256_wiped([rho, &n.to_le_bytes(), &[]], &mut v[..]);

        // 5: y[r] ← BitUnpack(v, γ_1 − 1, γ_1)    ▷ v is the first 32c bytes of the 640 squeezed
        bit_unpack(&v[0..32 * c], gamma1 - 1, gamma1, &mut y[r as usize]);

        // 6: end for
    }

    debug_assert!(
        y.iter().all(|r| is_in_range(r, gamma1 - 1, gamma1)),
        "Alg 34: s coeff out of range"
    );

    // 7: return y (written in place; see `ntt_into()`)
}
