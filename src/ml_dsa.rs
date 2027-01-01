// This file implements functionality from FIPS 204 sections 5.1 and 6 (Algorithms 1 and 6 to 8):
// Key Generation, Signing, Verification

use crate::encodings::{pk_decode, pk_encode, sig_decode, sig_encode, sk_decode, w1_encode};
use crate::hashing::{
    expand_a, expand_a_mul, expand_mask, expand_s, h256_xof, h256_xof_two, sample_in_ball,
    shake256_wiped,
};
use crate::helpers::{
    center, ensure, full_reduce32, infinity_norm, mat_vec_mul_into, mont_reduce, partial_reduce32,
};
use crate::high_low::{high_bits, low_bits, make_hint, power2round, use_hint};
use crate::ntt::{inv_ntt, inv_ntt_into, ntt, ntt_into, undo_ntt};
use crate::types::{PrivateKey, PublicKey, R, R0, T, T0};
use crate::{D, Q};
use rand_core::RngCore;
use sha3::digest::XofReader;
use zeroize::Zeroizing;


/// `sign_internal()` makes at most this many attempts. FIPS 204 Appendix C, Table 3, allows no
/// limit below 814, and NIST's list of potential corrections of 31 July 2026 raises that to 821. A
/// correct key reaches it with probability about 2^−256 or less. Without a limit, signing might
/// never end with a key whose t0 does not match its other parts, but `expand_private()` does not
/// load such a key. The limit also keeps the 16-bit counter κ from wrapping. Appendix C would
/// rather have none ("should not bound") and allows one ("may", as does footnote 10 on page 23).
const MAX_SIGN_ATTEMPTS: usize = 821;


/// # Algorithm 1: `ML-DSA.KeyGen()` on page 17.
/// Generates a public-private key pair.
///
/// **Input**: `rng` a cryptographically-secure random number generator. <br>
/// **Output**: Public key, `pk ∈ 𝔹^{32+32·k·(bitlen(q−1)−d)}`, and
///             private key, `sk ∈ 𝔹^{32+32+64+32·((ℓ+k)·bitlen(2·η)+d·k)}`
///
/// `xi` is where the seed goes, and the caller wipes it (FIPS 204 §3.6.3): with nothing to clean up
/// here, the compiler writes both keys straight into the result, without one more copy of them.
///
/// # Errors
/// Returns an error when the random number generator fails.
pub(crate) fn key_gen<const CTEST: bool, const K: usize, const L: usize, const PK_LEN: usize>(
    rng: &mut dyn RngCore, eta: i32, xi: &mut [u8; 32],
) -> Result<(PublicKey<K, L>, PrivateKey<K, L>), &'static str> {
    //
    // 1: ξ ← 𝔹^{32}    ▷ choose random seed
    // 2: if ξ = NULL then
    // 3:   return ⊥    ▷ return an error indication if random bit generation failed
    // 4: end if
    rng.try_fill_bytes(xi).map_err(|_| "KeyGen: Random number generator failed")?;

    // 5: return ML-DSA.KeyGen_internal(𝜉)
    Ok(key_gen_internal::<CTEST, K, L, PK_LEN>(eta, xi))
}


/// # Algorithm 6: `ML-DSA.KeyGen_internal(ξ)` on page 23.
/// Generates a public-private key pair from a seed.
///
/// **Input**: Seed `ξ ∈ 𝔹^{32}` (`xi`). <br>
/// **Output**: Public key, `pk ∈ 𝔹^{32+32·k·(bitlen(q−1)−d)}`, and
///             private key, `sk ∈ 𝔹^{32+32+64+32·((ℓ+k)·bitlen(2·η)+d·k)}`
pub(crate) fn key_gen_internal<
    const CTEST: bool,
    const K: usize,
    const L: usize,
    const PK_LEN: usize,
>(
    eta: i32, xi: &[u8; 32],
) -> (PublicKey<K, L>, PrivateKey<K, L>) {
    //
    // 1: (ρ, ρ′, K) ∈ 𝔹^{32} × 𝔹^{64} × 𝔹^{32} ← H(ξ||IntegerToBytes(k,1)||IntegerToBytes(ℓ,1),128)
    // ρ′ and K are wiped when they go out of scope (FIPS 204 §3.6.3); K is copied into sk
    let mut h2 = Zeroizing::new([0u8; 128]);
    shake256_wiped([xi, &[K.to_le_bytes()[0]], &[L.to_le_bytes()[0]]], &mut h2[..]);
    let rho: [u8; 32] = h2[0..32].try_into().expect("Alg 6: try_into fail");
    let rho_prime: &[u8; 64] = h2[32..96].try_into().expect("Alg 6: try_into fail");
    let cap_k: &[u8; 32] = h2[96..128].try_into().expect("Alg 6: try_into fail");

    // 2:    ▷ expand seed (in the standard this remark on step 1 has a line of its own)

    // 4: (s_1, s_2) ← ExpandS(ρ′)
    let mut s_1 = [R0; L];
    let mut s_2 = [R0; K];
    expand_s::<CTEST, K, L>(eta, rho_prime, &mut s_1, &mut s_2);

    // Both keys are built in place, so that there are fewer copies of their parts
    let mut pk = PublicKey { rho, tr: [0u8; 64], t1_d2_hat: [T0; K] };
    let mut sk = PrivateKey {
        rho,
        cap_k: *cap_k,
        tr: [0u8; 64],
        s_1_hat: [T0; L],
        s_2_hat: [T0; K],
        t_0_hat: [T0; K],
    };
    ntt_into(&s_1, &mut sk.s_1_hat); // NTT(s_1) of step 5; also step 2 of Algorithm 7

    // 3: Â ← ExpandA(ρ)    ▷ A is generated and stored in NTT representation as Â
    // 5: t ← NTT−1(Â ∘ NTT(s_1)) + s_2    ▷ compute t = As1 + s2
    // 6: (t_1, t_0) ← Power2Round(t)    ▷ compress t
    // Row by row, in `t_row()`: Â is sampled as it is used, and is never held as a whole
    let mut t_1 = [R0; K];
    let mut t_0 = [R0; K];
    for i in 0..K {
        (t_1[i], t_0[i]) = t_row::<CTEST, L>(&rho, i, &sk.s_1_hat, &s_2[i]);
    }

    // 7:    ▷ PowerTwoRound [sic] is applied componentwise (see explanatory text in Section 7.4)

    // 8: pk ← pkEncode(ρ, t_1)
    // 9: tr ← H(pk, 64)
    let mut h8 = h256_xof(&[&pk_encode::<K, PK_LEN>(&rho, &t_1)]);
    h8.read(&mut pk.tr);
    sk.tr = pk.tr;

    // 10: sk ← skEncode(ρ, K, tr, s_1, s_2, t_0)     ▷ K and tr are for use in signing
    // The sk struct has pre-computes rather than byte array; see `to_bytes()` in lib.rs for latter

    // Precompute the last term of algorithm 8 `Verify_internal()` step 9 on page 27
    // 9: 𝐰′Approx ← NTT−1(Â ∘ NTT(𝐳) − NTT(𝑐) ∘ NTT(𝐭1 ⋅ 2^𝑑))    ▷ 𝐰′Approx = 𝐀𝐳 − 𝑐𝐭1 ⋅ 2^𝑑
    pk.t1_d2_hat = ntt_t1_d2(&t_1);

    // Now we shift to Algorithm 7 `Sign_internal()` on page 25

    // 2: ŝ_1 ← NTT(s_1)
    // --> calculated above

    // 3: ŝ_2 ← NTT(s_2)
    ntt_into(&s_2, &mut sk.s_2_hat);

    // 4: t̂_0 ← NTT(t_0)
    ntt_into(&t_0, &mut sk.t_0_hat);

    // 11: return (pk, sk)    ▷ of Algorithm 6 again
    (pk, sk)
}


/// Row `i` of `(t_1, t_0) ← Power2Round(NTT−1(Â ∘ NTT(s_1)) + s_2)`: steps 3, 5 and 6 of
/// Algorithm 6. Callers go row by row, which takes less stack than whole vectors.
fn t_row<const CTEST: bool, const L: usize>(
    rho: &[u8; 32], i: usize, s_1_hat: &[T; L], s_2: &R,
) -> (R, R) {
    let mut as1_hat = [T0; 1];
    expand_a_mul::<CTEST, L>(rho, i, s_1_hat, &mut as1_hat);
    let mut as1 = [R0; 1];
    inv_ntt_into(&as1_hat, &mut as1);
    let t = R(core::array::from_fn(|n| full_reduce32(as1[0].0[n] + s_2.0[n])));
    power2round(&t)
}


/// `NTT(t_1 ⋅ 2^𝑑)`, from step 9 of Algorithm 8. As `t_1` is below 2^10, `t_1 ⋅ 2^𝑑` is below q.
fn ntt_t1_d2<const K: usize>(t_1: &[R; K]) -> [T; K] {
    ntt(&core::array::from_fn(|k| R(core::array::from_fn(|n| t_1[k].0[n] << D))))
}


/// Message representative 𝜇 ← H(BytesToBits(𝑡𝑟)||𝑀′, 64), step 6 of Algorithm 7 and step 7 of
/// Algorithm 8. The input is all of `head` and then all of `tail`, so nothing is concatenated. The
/// message of pure ML-DSA, which may be in parts, is passed in `tail`.
/// Absorbing the parts in order gives the same hash as their concatenation (FIPS 204 §3.7).
// Callers build `head` before the closure that calls this. When it was built inside, rustc 1.87 to
// 1.91 were seen to pass a wrong length of `ctx` on RISC-V at opt-level "z" (LLVM bug, fixed in
// llvm-project #177126).
pub(crate) fn mu(head: &[&[u8]], tail: &[&[u8]]) -> [u8; 64] {
    let mut h = h256_xof_two(head, tail);
    let mut mu = [0u8; 64];
    h.read(&mut mu);
    mu
}


/// # Algorithm 7: ML-DSA.Sign_internal(𝑠𝑘, 𝑀 ′ , 𝑟𝑛𝑑) on page 25.
/// Deterministic algorithm to generate a signature for a formatted message 𝑀 ′.
///
/// **Input**:  Private key 𝑠𝑘 ∈ 𝔹^{32+32+64+32⋅((ℓ+𝑘)⋅bitlen(2𝜂)+𝑑𝑘)},
///             formatted message 𝑀′ ∈ {0, 1}∗, and
///             per message randomness or dummy variable rnd ∈ 𝔹^{32}. <br>
/// **Output**: Signature 𝜎 ∈ 𝔹^{𝜆/4+ℓ⋅32⋅(1+bitlen(𝛾1−1))+𝜔+𝑘}.
///
/// # Errors
/// Returns an error after `MAX_SIGN_ATTEMPTS` rejected attempts (FIPS 204 Appendix C).
// Note the caller assembles M′ and passes the message representative μ (step 6, see `mu()`),
// so that pure, pre-hash, internal and external-μ signing all share this function.
// Further, a deserialized private key struct has a variety of pre-computed
// elements ready-to-go.
#[allow(clippy::similar_names, clippy::many_single_char_names, clippy::too_many_arguments)]
pub(crate) fn sign_internal<
    const CTEST: bool,
    const K: usize,
    const L: usize,
    const LAMBDA_DIV4: usize,
    const SIG_LEN: usize,
    const W1_LEN: usize,
>(
    beta: i32, gamma1: i32, gamma2: i32, omega: i32, tau: i32, esk: &PrivateKey<K, L>,
    mu: &[u8; 64], rnd: &[u8; 32],
) -> Result<[u8; SIG_LEN], &'static str> {
    //
    // 1: (ρ, K, tr, s_1, s_2, t_0) ← skDecode(sk)
    // --> calculated when the key was loaded (`expand_private()`) or made (`key_gen_internal()`)
    // Extract elements from private key (tr is used by the caller, for μ)
    let PrivateKey { rho, cap_k, tr: _, s_1_hat, s_2_hat, t_0_hat } = esk;
    //
    // 2: ŝ_1 ← NTT(s_1)    ▷ `s_1_hat`
    // --> extracted from the private key struct above
    //
    // 3: ŝ_2 ← NTT(s_2)    ▷ `s_2_hat`
    // --> extracted from the private key struct above
    //
    // 4: t̂_0 ← NTT(t_0)    ▷ `t_0_hat`
    // --> extracted from the private key struct above
    //
    // 5: Â ← ExpandA(ρ)    ▷ A is generated and stored in NTT representation as Â
    // Only signing keeps it as a whole (`cap_a_hat`): every attempt needs all of it.
    let mut cap_a_hat = [const { [T0; L] }; K];
    expand_a::<CTEST, K, L>(rho, &mut cap_a_hat);

    // 6: μ ← H(BytesToBits(tr)||M′, 64)    ▷ message representative that may optionally be
    //    computed in a different cryptographic module
    // --> computed by the caller with `mu()` and passed in

    // 7: ρ″ ← H(K || rnd || μ, 64)    ▷ compute private random seed; ρ″ is `rho_prime` here
    // ρ″ is wiped when it goes out of scope (FIPS 204 §3.6.3)
    let mut rho_prime = Zeroizing::new([0u8; 64]);
    shake256_wiped([cap_k, rnd, mu], &mut rho_prime[..]);

    // 8: κ ← 0    ▷ initialize counter κ
    // 9: (z, h) ← ⊥    ▷ we will handle ⊥ inline with 'continue'
    // 10: while (z, h) = ⊥ do    ▷ rejection sampling loop (with continue for ⊥)
    // 31: κ ← κ + ℓ    ▷ increment counter
    for kappa in (0u16..).step_by(L).take(MAX_SIGN_ATTEMPTS) {
        //
        // From here to step 26, `y`, `w`, `z`, `r0` and `c_t_0` are written where they stay, and so
        // wiped there when they are dropped; see `ntt_into()`.
        //
        // 11: y ∈ R_q^ℓ ← ExpandMask(ρ″, κ)
        let mut y = [R0; L];
        expand_mask(gamma1, &rho_prime, kappa, &mut y);

        // 12: w ← NTT−1(Â ∘ NTT(y))
        let mut w = [R0; K];
        {
            let mut y_hat = [T0; L];
            ntt_into(&y, &mut y_hat);
            let mut ay_hat = [T0; K];
            mat_vec_mul_into(&cap_a_hat, &y_hat, &mut ay_hat);
            inv_ntt_into(&ay_hat, &mut w);
        }

        // 13: w_1 ← HighBits(w)    ▷ signer’s commitment
        let w_1: [R; K] =
            core::array::from_fn(|k| R(core::array::from_fn(|n| high_bits(gamma2, w[k].0[n]))));

        // 14:    ▷ HighBits is applied componentwise (see explanatory text in Section 7.4)

        // 15: c̃ ← H(μ||w1Encode(w_1), λ/4)    ▷ commitment hash
        let mut w1_tilde = [0u8; W1_LEN];
        w1_encode::<K>(gamma2, &w_1, &mut w1_tilde);
        let mut h15 = h256_xof(&[mu, &w1_tilde]);
        let mut c_tilde = [0u8; LAMBDA_DIV4];
        h15.read(&mut c_tilde);

        // 16: c ∈ R_q ← SampleInBall(c̃)    ▷ verifier’s challenge
        let c: R = sample_in_ball::<CTEST>(tau, &c_tilde);

        // 17: ĉ ← NTT(c)
        let c_hat: &T = &ntt(&[c])[0];

        // 18: ⟨⟨cs_1⟩⟩ ← NTT−1(ĉ ∘ ŝ_1)    ▷ in `z`, where step 20 adds y
        let mut z = [R0; L];
        challenge_times(c_hat, s_1_hat, &mut z);

        // 19: ⟨⟨cs_2⟩⟩ ← NTT−1(ĉ ∘ ŝ_2)    ▷ in `r0`, which step 21 replaces
        let mut r0 = [R0; K];
        challenge_times(c_hat, s_2_hat, &mut r0);

        // Steps 20, 21 and 26 add and subtract secret coefficients, all within ±q, so nothing nears
        // the limits of an i32. The arithmetic wraps, as in `partial_reduce32()`, so that a release
        // build with overflow checks on has no overflow-check branch on these values.
        //
        // 20: z ← y + ⟨⟨cs_1⟩⟩    ▷ signer’s response
        for l in 0..L {
            // Form required by formal verification: an index, not `zip()`
            for (n, z) in z[l].0.iter_mut().enumerate() {
                *z = partial_reduce32(y[l].0[n].wrapping_add(*z));
            }
        }

        // 21: r0 ← LowBits(w − ⟨⟨cs_2⟩⟩)    ▷ w keeps the difference, for step 26
        for k in 0..K {
            // Form required by formal verification: an index, not `zip()`
            for (n, r0) in r0[k].0.iter_mut().enumerate() {
                w[k].0[n] = partial_reduce32(w[k].0[n].wrapping_sub(*r0));
                *r0 = low_bits(gamma2, w[k].0[n]);
            }
        }

        // 22:    ▷ LowBits is applied componentwise (see explanatory text in Section 7.4)

        // 23: if ||z||∞ ≥ γ1 − β or ||r0||∞ ≥ γ2 − β then (z, h) ← ⊥    ▷ validity checks
        // An attempt whose z is rejected must show no more than that, so it ends before the norm of
        // r0 is computed. Later tests may show their results: an accepted z and its c are
        // independent of the key, and w − c·s2 = Az − c·t (CRYSTALS-Dilithium v3.1, appendix B).
        let z_norm = infinity_norm(&z);
        // CTEST is used only for constant-time measurements via `dudect`
        if !CTEST && (z_norm >= (gamma1 - beta)) {
            continue;
        }
        let r0_norm = infinity_norm(&r0);
        if !CTEST && (r0_norm >= (gamma2 - beta)) {
            continue;
            //
            // 24: else  ... not needed with 'continue'
        }

        // 25: ⟨⟨ct_0⟩⟩ ← NTT−1(ĉ ∘ t̂_0)    ▷ `c_t_0`
        let mut c_t_0 = [R0; K];
        challenge_times(c_hat, t_0_hat, &mut c_t_0);

        // 26: h ← MakeHint(−⟨⟨ct_0⟩⟩, w − ⟨⟨cs_2⟩⟩ + ⟨⟨ct_0⟩⟩)    ▷ Signer’s hint
        let h: [R; K] = core::array::from_fn(|k| {
            R(core::array::from_fn(|n| {
                make_hint(
                    gamma2,
                    Q.wrapping_sub(c_t_0[k].0[n]), // no reduce
                    partial_reduce32(w[k].0[n].wrapping_add(c_t_0[k].0[n])),
                )
            }))
        });

        // 27:    ▷ MakeHint is applied componentwise (see explanatory text in Section 7.4)

        // If c·t0 is too large, the `||` below skips counting the hints, so the time shows which
        // test failed. That test depends only on c and t0, and t0 need not be regarded as secret
        // (FIPS 204 §6.1). It can fail only for ML-DSA-44 (elsewhere τ·2^12 < γ2), in about 7 of
        // 10^9 attempts that reach it.
        //
        // 28: if ||⟨⟨ct_0⟩⟩||∞ ≥ γ2 or the number of 1’s in h is greater than ω, then (z, h) ← ⊥
        // CTEST is used only for constant-time measurements via `dudect`
        if !CTEST
            && ((infinity_norm(&c_t_0) >= gamma2)
                // Form required by formal verification: `fold()`, not `map().sum()`
                || (h.iter().fold(0, |n, h_i| n + h_i.0.iter().sum::<i32>()) > omega))
        {
            continue;
            // 29: end if
        }

        // 30: end if  (not needed as ⊥-related logic uses continue)

        // if we made it here, we passed the 'continue' conditions, so have a solution
        // 33: σ ← sigEncode(c̃, z mod± q, h)
        // 34: return σ
        center(&mut z);
        return Ok(sig_encode::<CTEST, K, L, LAMBDA_DIV4, SIG_LEN>(
            gamma1, omega, &c_tilde, &z, &h,
        ));

        // 32: end while
    }

    // Appendix C: stop after MAX_SIGN_ATTEMPTS, and return the same error every time
    Err("ML-DSA.Sign: too many attempts")
}


/// ⟨⟨c·s⟩⟩ ← NTT−1(ĉ ∘ ŝ), for steps 18, 19 and 25 of signing. The product with `s_1` or `s_2`
/// gives that vector away, so it is written in place; see `ntt_into()`. One polynomial after the
/// other takes less stack than whole vectors.
/// `ĉ ∘ ŝ` is Algorithm 47, `ScalarVectorNTT(ĉ, v̂)`; each product keeps a factor 2^−32 from
/// `mont_reduce()`, which `inv_ntt_into()` takes out.
fn challenge_times<const N: usize>(c_hat: &T, s_hat: &[T; N], out: &mut [R; N]) {
    // Form required by formal verification: an index, not `zip()`
    for (k, out) in out.iter_mut().enumerate() {
        let mut product = [T0];
        for (n, e) in product[0].0.iter_mut().enumerate() {
            *e = mont_reduce(i64::from(c_hat.0[n]) * i64::from(s_hat[k].0[n]));
        }
        inv_ntt_into(&product, core::array::from_mut(out));
    }
}


/// # Algorithm 8: ML-DSA.Verify_internal(𝑝𝑘, 𝑀′, 𝜎) on page 27.
/// Internal function to verify a signature 𝜎 for a formatted message 𝑀′.
///
/// **Input**:  Public key 𝑝𝑘 ∈ 𝔹^{32+32𝑘(bitlen(𝑞−1)−𝑑)},
///             message 𝑀′ ∈ {0, 1}∗,
///             Signature 𝜎 ∈ 𝔹^{𝜆/4+ℓ⋅32⋅(1+bitlen(𝛾1 −1))+𝜔+𝑘}. <br>
/// **Output**: Boolean
// Note the caller assembles M′ and passes the message representative μ (step 7, see `mu()`),
// so that pure, pre-hash, internal and external-μ verification all share this function.
// Further, a deserialized public key struct has a variety of pre-computed
// elements ready-to-go.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(crate) fn verify_internal<
    const K: usize,
    const L: usize,
    const LAMBDA_DIV4: usize,
    const SIG_LEN: usize,
    const W1_LEN: usize,
>(
    beta: i32, gamma1: i32, gamma2: i32, omega: i32, tau: i32, epk: &PublicKey<K, L>,
    mu: &[u8; 64], sig: &[u8; SIG_LEN],
) -> bool {
    //
    // 1: (ρ, t_1) ← pkDecode(pk)    ▷ pull out pre-computed elements
    let PublicKey { rho, tr: _, t1_d2_hat } = epk;

    // 2: (c̃, z, h) ← sigDecode(σ)    ▷ signer’s commitment hash c̃, response z, and hint h
    let Ok((c_tilde, z, h)): Result<([u8; LAMBDA_DIV4], [R; L], [R; K]), &'static str> =
        sig_decode(gamma1, omega, sig)
    else {
        return false;
    };

    // 3: if h = ⊥ then return false    ▷ hint was not properly encoded
    // --> done above, in the `else`: `sig_decode()` returns an error for such a hint
    // 4: end if

    debug_assert!(infinity_norm(&z) <= gamma1, "Alg 8: i_norm out of range"); // Fuzz target


    // 6: tr ← H(pk, 64)
    // --> extracted from public key pre-computes, and used by the caller for μ

    // 7: μ ← (H(BytesToBits(tr)||M′, 64))    ▷ message representative that may optionally be
    //    computed in a different cryptographic module
    // --> computed by the caller with `mu()` and passed in

    // 8: c ∈ R_q ← SampleInBall(c̃)    ▷ compute verifier’s challenge from c̃
    let c: R = sample_in_ball::<false>(tau, &c_tilde);

    // 5: Â ← ExpandA(ρ)    ▷ A is generated and stored in NTT representation as Â
    // 9: w′Approx ← NTT−1(Â ∘ NTT(z) − NTT(c) ∘ NTT(t_1 ⋅ 2^d))    ▷ w′Approx = Az − ct1 ⋅ 2^d
    // 10: w′_1 ← UseHint(h, w′Approx)    ▷ reconstruction of signer’s commitment
    // Row by row (`wp_approx`, `wp_1`): `expand_a_mul()` samples row k of Â and multiplies it with
    // NTT(z). Each product in T_q has a factor 2^−32 from `mont_reduce()`; `inv_ntt()` removes it.
    let z_hat: [T; L] = ntt(&z);
    let c_hat: &T = &ntt(&[c])[0];
    let mut wp_1 = [R0; K];
    for k in 0..K {
        let mut az_hat = [T0; 1];
        expand_a_mul::<false, L>(rho, k, &z_hat, &mut az_hat);
        // NTT(t_1 · 2^d) --> extracted from public key struct
        // Form required by formal verification: `wp_approx[0]`, not `let [wp_approx]`
        let wp_approx = inv_ntt(&[T(core::array::from_fn(|n| {
            az_hat[0].0[n] - mont_reduce(i64::from(c_hat.0[n]) * i64::from(t1_d2_hat[k].0[n]))
        }))]);
        wp_1[k] = R(core::array::from_fn(|n| use_hint(gamma2, h[k].0[n], wp_approx[0].0[n])));
    }

    // 11:    ▷ UseHint is applied componentwise (see explanatory text in Section 7.4)

    // 12: c̃′ ← H(μ||w1Encode(w′_1), λ/4)    ▷ hash it; this should match c̃
    let mut tmp = [0u8; W1_LEN];
    w1_encode::<K>(gamma2, &wp_1, &mut tmp);
    let mut h12 = h256_xof(&[mu, &tmp]);
    let mut c_tilde_p = [0u8; LAMBDA_DIV4];
    h12.read(&mut c_tilde_p);

    // 13: return [[ ||z||∞ < γ1 − β]] and [[c̃ = c̃′]]
    let left = infinity_norm(&z) < (gamma1 - beta);
    let right = c_tilde == c_tilde_p; // verify() is not CT
    left && right
}


/// Expand the private/secret key by pre-calculating some constants used in the signing process.
/// This is only used in the `try_from_bytes()` deserialization functionality.
///
/// # Errors
/// Returns an error on malformed private key, and on a key whose parts do not agree.
pub(crate) fn expand_private<
    const K: usize,
    const L: usize,
    const PK_LEN: usize,
    const SK_LEN: usize,
>(
    eta: i32, sk: &[u8; SK_LEN],
) -> Result<PrivateKey<K, L>, &'static str> {
    //
    // Steps 1 to 4 of Algorithm 7 `Sign_internal()`, done once, when the key is loaded:
    // 1: (ρ, K, tr, s_1, s_2, t_0) ← skDecode(sk)
    let mut s_1 = [R0; L];
    let mut s_2 = [R0; K];
    let mut t_0 = [R0; K];
    let (rho, cap_k, tr) = sk_decode(eta, sk, &mut s_1, &mut s_2, &mut t_0)?;

    let mut key = PrivateKey {
        rho: *rho,
        cap_k: *cap_k,
        tr: *tr,
        s_1_hat: [T0; L],
        s_2_hat: [T0; K],
        t_0_hat: [T0; K],
    };

    // 2: ŝ_1 ← NTT(s_1)
    ntt_into(&s_1, &mut key.s_1_hat);

    // Beyond FIPS 204: the parts of the key must agree. t = A·s1 + s2 is recomputed as in key
    // generation (Algorithm 6, steps 3 and 5 to 9); a key with another t0 or tr is rejected.
    // Signatures from such a key can fail to verify, and signing can reach the attempt limit.
    {
        let mut t_1 = [R0; K];
        let mut diff = 0i32;
        for i in 0..K {
            let (t_1_i, t_0_i) = t_row::<false, L>(rho, i, &key.s_1_hat, &s_2[i]);

            // t0 is secret, so the differences are gathered and tested once
            for n in 0..256 {
                diff |= t_0_i.0[n] ^ t_0[i].0[n];
            }
            t_1[i] = t_1_i;
        }
        ensure!(diff == 0, "Alg 25: t0 does not match s1 and s2");

        let mut tr_calc = [0u8; 64];
        let mut h = h256_xof(&[&pk_encode::<K, PK_LEN>(rho, &t_1)]);
        h.read(&mut tr_calc);
        ensure!(tr_calc == *tr, "Alg 25: tr does not match the public key");
    }

    // 3: ŝ_2 ← NTT(s_2)
    ntt_into(&s_2, &mut key.s_2_hat);

    // 4: t̂_0 ← NTT(t_0)
    ntt_into(&t_0, &mut key.t_0_hat);

    Ok(key)
}


/// Expand the public key by pre-calculating some constants used in the verification process.
/// This is only used in the `try_from_bytes()` deserialization functionality.
pub(crate) fn expand_public<const K: usize, const L: usize, const PK_LEN: usize>(
    pk: &[u8; PK_LEN],
) -> PublicKey<K, L> {
    //
    // Steps 1 and 6 of Algorithm 8 `Verify_internal()`, and a part of step 9, done once, when the
    // key is loaded:
    // 1: (ρ,t_1) ← pkDecode(pk)
    let (rho, t_1): (&[u8; 32], [R; K]) = pk_decode(pk);

    // 6: tr ← H(pk, 64)
    let mut h6 = h256_xof(&[pk]);
    let mut tr = [0u8; 64];
    h6.read(&mut tr);

    // the last term of:
    // 9: 𝐰′Approx ← NTT−1(Â ∘ NTT(𝐳) − NTT(𝑐) ∘ NTT(𝐭1 ⋅ 2^𝑑))    ▷ 𝐰′Approx = 𝐀𝐳 − 𝑐𝐭1 ⋅ 2^𝑑
    let t1_d2_hat: [T; K] = ntt_t1_d2(&t_1);

    PublicKey { rho: *rho, tr, t1_d2_hat }
}


/// Generate public key corresponding to a private key
pub(crate) fn private_to_public_key<const K: usize, const L: usize>(
    sk: &PrivateKey<K, L>,
) -> PublicKey<K, L> {
    // Extract the pre-computes
    let PrivateKey { rho, tr, s_1_hat, s_2_hat, .. } = sk;

    let mut s_2 = [R0; K];
    undo_ntt(s_2_hat, &mut s_2);

    // Algorithm 6 `KeyGen_internal()` again, from the parts of the private key:
    // 3: Â ← ExpandA(ρ)    ▷ A is generated and stored in NTT representation as Â
    // 5: t ← NTT−1(Â ∘ NTT(s_1)) + s_2    ▷ compute t = As1 + s2
    // 6: (t_1, t_0) ← Power2Round(t)    ▷ compress t
    let mut t_1 = [R0; K];
    for i in 0..K {
        (t_1[i], _) = t_row::<false, L>(rho, i, s_1_hat, &s_2[i]);
    }

    // 8: pk ← pkEncode(ρ, t_1)    ▷ not as bytes: the struct keeps ρ, and t_1 as NTT(t_1 ⋅ 2^d)
    // Algorithm 8, step 9, last term: 𝐰′Approx ← NTT−1(Â ∘ NTT(𝐳) − NTT(𝑐) ∘ NTT(𝐭1 ⋅ 2^𝑑))
    let t1_d2_hat: [T; K] = ntt_t1_d2(&t_1);

    // 11: return (pk, sk)    ▷ pk alone, with the tr of step 9 from the private key
    PublicKey { rho: *rho, tr: *tr, t1_d2_hat }
}


#[cfg(test)]
mod tests {
    use super::*;

    // Signing stops after 821 attempts; see `MAX_SIGN_ATTEMPTS`. `expand_private()` rejects a key
    // whose t0 does not match, so the key is built here: ML-DSA-44, with each t0 coefficient 2^12
    // or −2^12 + 1 at random. With this μ and rnd 12 every attempt is rejected.
    #[test]
    fn sign_attempt_limit_44() {
        let (_pk, mut sk) = key_gen_internal::<false, 4, 4, 1312>(2, &[9u8; 32]);
        let mut state: u64 = 0x1234_5678_9abc_def1;
        let t_0: [R; 4] = core::array::from_fn(|_| {
            R(core::array::from_fn(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                if state & 1 == 0 {
                    1 << 12
                } else {
                    1 - (1 << 12)
                }
            }))
        });
        sk.t_0_hat = ntt(&t_0);
        let mu = mu(&[&sk.tr, &[0u8], &[0u8], b"m"], &[]);
        // The limit is exact: rnd 1937 signs on attempt 821, and rnd 3526 would need 822
        let too_many = Some("ML-DSA.Sign: too many attempts");
        for (n, error) in [(12u32, too_many), (1937, None), (3526, too_many)] {
            let mut rnd = [0u8; 32];
            rnd[..4].copy_from_slice(&n.to_le_bytes());
            let res = sign_internal::<false, 4, 4, 32, 2420, 768>(
                78,
                1 << 17,
                (Q - 1) / 88,
                80,
                39,
                &sk,
                &mu,
                &rnd,
            );
            assert_eq!(res.err(), error, "rnd {n}");
        }
        // Every public signing function ends in `try_multipart_sign_with_rng()` or
        // `try_hash_sign_with_rng()`, which must return this error. Seed 12 makes the first call
        // above; with a zero digest, HashML-DSA signing reaches the limit as well.
        #[cfg(feature = "ml-dsa-44")]
        {
            use crate::{pre_hash::SHA2_256, traits::Signer};
            let mut rnd = [0u8; 32];
            rnd[0] = 12;
            let pure = sk.try_sign_with_seed(&rnd, b"m", &[]);
            let hash = sk.try_hash_sign_with_seed(&rnd, &[0; 32], &[], &SHA2_256);
            assert_eq!((pure.err(), hash.err()), (too_many, too_many));
        }
    }
}
