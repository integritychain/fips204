#![no_std]
#![deny(clippy::pedantic, missing_docs, unsafe_code)]
// Almost all of the 'allow' category...
#![deny(absolute_paths_not_starting_with_crate, dead_code)]
#![deny(elided_lifetimes_in_paths, explicit_outlives_requirements, keyword_idents)]
#![deny(let_underscore_drop, macro_use_extern_crate, meta_variable_misuse, missing_abi)]
#![deny(non_ascii_idents, rust_2021_incompatible_closure_captures)]
#![deny(rust_2021_incompatible_or_patterns, rust_2021_prefixes_incompatible_syntax)]
#![deny(rust_2021_prelude_collisions, single_use_lifetimes, trivial_casts)]
#![deny(trivial_numeric_casts, unreachable_pub, unsafe_op_in_unsafe_fn, unstable_features)]
#![deny(unused_extern_crates, unused_import_braces, unused_lifetimes, unused_macro_rules)]
#![deny(unused_qualifications, unused_results, variant_size_differences)]
// Warnings are errors in CI (RUSTFLAGS=-Dwarnings), not here, so that a newer compiler
// does not break downstream builds. A build without a parameter set has nothing to export;
// keep it error-free for feature-matrix tests such as Debian's.
#![cfg_attr(
    not(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87")),
    allow(dead_code, unreachable_pub, unused_macros)
)]
//
#![doc = include_str!("../README.md")]

// TODO Roadmap
//  1. Always more testing...
//  2. Performance optimizations

// Implements FIPS 204 Module-Lattice-Based Digital Signature Standard.
// See <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>

// Functionality map per FIPS 204
//
// Algorithm 1 ML-DSA.KeyGen() on page 17                   --> from lib.rs to ml_dsa.rs
// Algorithm 2 ML-DSA.Sign(sk,M,ctx) on page 18             --> lib.rs
// Algorithm 3 ML-DSA.Verify(pk,M,s,ctx) on page 18         --> lib.rs
// Algorithm 4 HashML-DSA.Sign(sk,M,ctx,PH) on page 20      --> lib.rs
// Algorithm 5 HashML-DSA.Verify(pk,M,s,ctx,PH) on page 21  --> lib.rs
// Algorithm 6 ML-DSA.KeyGen_internal(x) on page 23         --> ml_dsa.rs
// Algorithm 7 ML-DSA.Sign_internal(sk,M',rnd) on page 25   --> ml_dsa.rs
// Algorithm 8 ML-DSA.Verify_internal(pk,M',s) on page 27   --> ml_dsa.rs
// Algorithm 9 IntegerToBits(x,a) on page 28               --> (optimized away) conversion.rs
// Algorithm 10 BitsToInteger(y,a) on page 28               --> (optimized away) conversion.rs
// Algorithm 11 IntegerToBytes(x,a) on page 28              --> (optimized away) conversion.rs
// Algorithm 12 BitsToBytes(y) on page 29                   --> (optimized away) conversion.rs
// Algorithm 13 BytesToBits(z) on page 29                   --> (optimized away) conversion.rs
// Algorithm 14 CoeffFromThreeBytes(b0,b1,b2) on page 29    --> conversion.rs
// Algorithm 15 CoeffFromHalfByte(b) on page 30             --> conversion.rs
// Algorithm 16 SimpleBitPack(w,b) on page 30               --> conversion.rs
// Algorithm 17 BitPack(w,a,b) on page 30                   --> conversion.rs
// Algorithm 18 SimpleBitUnpack(v,b) on page 31             --> conversion.rs
// Algorithm 19 BitUnpack(v,a,b) on page 31                 --> conversion.rs
// Algorithm 20 HintBitPack(h) on page 32                   --> conversion.rs
// Algorithm 21 HintBitUnpack(y) on page 32                 --> conversion.rs
// Algorithm 22 pkEncode(ρ,t1) on page 33                   --> encodings.rs
// Algorithm 23 pkDecode(pk) on page 33                     --> encodings.rs
// Algorithm 24 skEncode(ρ,K,tr,s1,s2,t0) on page 34        --> encodings.rs
// Algorithm 25 skDecode(sk) on page 34                     --> encodings.rs
// Algorithm 26 sigEncode(c˜,z,h) on page 35                --> encodings.rs
// Algorithm 27 sigDecode(σ) on page 35                     --> encodings.rs
// Algorithm 28 w1Encode(w1) on page 35                     --> encodings.rs
// Algorithm 29 SampleInBall(ρ) on page 36                  --> hashing.rs
// Algorithm 30 RejNTTPoly(ρ) on page 37                    --> hashing.rs
// Algorithm 31 RejBoundedPoly(ρ) on page 37                --> hashing.rs
// Algorithm 32 ExpandA(ρ) on page 38                       --> hashing.rs
// Algorithm 33 ExpandS(ρ) on page 38                       --> hashing.rs
// Algorithm 34 ExpandMask(ρ,µ) on page 38                  --> hashing.rs
// Algorithm 35 Power2Round(r) on page 40                   --> high_low.rs
// Algorithm 36 Decompose(r) on page 40                     --> high_low.rs
// Algorithm 37 HighBits(r) on page 40                      --> high_low.rs
// Algorithm 38 LowBits(r) on page 41                       --> high_low.rs
// Algorithm 39 MakeHint(z,r) on page 41                    --> high_low.rs
// Algorithm 40 UseHint(h,r) on page 41                     --> high_low.rs
// Algorithm 41 NTT(w) on page 43                           --> ntt.rs
// Algorithm 42 NTT−1(wˆ) on page 44                        --> ntt.rs
// Algorithm 43 BitRev8(m) on page 44                       --> not needed (precomputed zeta table)
// Algorithm 44 AddNTT(a,b)̂ on page 45                      --> helpers.rs within 46:AddVectorNTT
// Algorithm 45 MultiplyNTT(a,b)̂ on page 45                 --> helpers.rs
// Algorithm 46 AddVectorNTT(v,w) on page 45                --> helpers.rs
// Algorithm 47 ScalarVectorNTT(c,v)̂ on page 46             --> not implemented standalone
// Algorithm 48 MatrixVectorNTT(M,v) on page 46             --> helpers.rs
// Algorithm 49 MontgomeryReduce(a) on page 50              --> helpers.rs
// Types are in types.rs, traits are in traits.rs...

// Note that debug_assert! statements enforce correct program construction and are not involved
// in any operational dataflow (so are good fuzz targets). The ensure! statements implement
// conservative dataflow validation and do not panic. Separately, functions are only generic
// over security parameters that are directly involved in memory allocation (on the stack).
// Some coding oddities are driven by 'clippy pedantic' and the fact that Rust doesn't currently
// do well with arithmetic on generic parameters.

// Note that the `CTEST` generic parameter supports constant-time measurements by dudect. This
// is done by minimally removing timing variability of non-secret data (such as the rejection
// sampling of hash derived from rho). All normal crate functionality has this disabled (set to
// `false`) except for the single function (per namespace) `dudect_keygen_sign_with_rng()`
// which is only exposed when the non-default `dudect` feature is enabled.

// Test and measurement hooks are `#[deprecated]` and live behind non-default features, so a
// normal build never has them. The `acvp-internal` feature adds `#[doc(hidden)]` methods
// `sign_internal()`, `sign_mu()`, `verify_internal()` and `verify_mu()`, so that every NIST
// vector runs, including the internal and external-µ groups. The crate's own tests enable it
// through a dev-dependency on the crate itself. The dudect harness enables `dudect`.

/// The `rand_core` types are re-exported so that users of fips204 do not
/// have to worry about using the exact correct version of `rand_core`.
pub use rand_core::{CryptoRng, Error as RngError, RngCore};

mod conversion;
mod encodings;
mod hashing;
mod helpers;
mod high_low;
mod ml_dsa;
mod ntt;
mod types;

/// All functionality is covered by traits.
pub mod traits;
pub use crate::types::pre_hash;

/// Largest `PH(M)` accepted by HashML-DSA sign and verify. A longer digest is rejected
/// rather than absorbed into the internal message representative.
const MAX_PREHASH_LEN: usize = 1024;

/// Checks the pre-hash inputs of HashML-DSA sign and verify (Algorithms 4 and 5). `hash_oid`
/// must be a DER-encoded OID (tag 0x06, short-form length, content), so that 𝑀′ fixes where the
/// OID ends and the digest begins. For an OID in [`pre_hash`], `hash` must be exactly as long as
/// that function's output: the library does not hash, so this catches a message passed where its
/// digest belongs. Any other OID takes a digest of up to 1024 bytes.
fn check_pre_hash(hash: &[u8], hash_oid: &[u8]) -> Result<(), &'static str> {
    helpers::ensure!(!hash_oid.is_empty(), "HashML-DSA.Sign: OID is empty");
    helpers::ensure!(
        hash_oid.len() >= 3
            && hash_oid[0] == 0x06
            && hash_oid[1] < 0x80
            && usize::from(hash_oid[1]) == hash_oid.len() - 2,
        "HashML-DSA.Sign: OID is not DER encoded"
    );
    helpers::ensure!(
        hash.len() <= MAX_PREHASH_LEN,
        "Hash of message is too long, should not be more than 1KiB"
    );
    if let Some(len) = pre_hash::digest_len(hash_oid) {
        helpers::ensure!(
            hash.len() == len,
            "HashML-DSA.Sign: digest length does not match the OID"
        );
    }
    Ok(())
}

// Applies across all security parameter sets
const Q: i32 = 8_380_417; // 2^23 - 2^13 + 1 = 0x7FE001; page 15 table 1 first row
const ZETA: i32 = 1753; // See section 2.5 of FIPS 204; page 15 table 1 second row
const D: u32 = 13; // See page 15 table 1 third row

// This common functionality is injected into each security parameter set namespace, and is
// largely a lightweight wrapper into the ml_dsa functions.
macro_rules! functionality {
    () => {
        use crate::encodings;
        use crate::helpers;
        use crate::ml_dsa;
        use crate::ntt;
        use crate::traits::{KeyGen, SerDes, Signer, Verifier};
        use crate::types;
        use rand_core::CryptoRngCore;

        use crate::{D, Q};
        const BETA: i32 = TAU * ETA;
        const LAMBDA_DIV4: usize = LAMBDA / 4;
        const W1_LEN: usize = 32 * K * helpers::bit_length((Q - 1) / (2 * GAMMA2) - 1);
        const CTEST: bool = false; // When true, the logic goes into CT test mode


        // ----- 'EXTERNAL' DATA TYPES -----

        /// Empty struct that implements the [`crate::traits::KeyGen`] trait, for keypair generation.
        pub struct KG();


        /// Private key specific to the target security parameter set that contains
        /// precomputed elements which improves signature performance.
        ///
        /// Implements the [`crate::traits::Signer`] and [`crate::traits::SerDes`] traits.
        // Note: #[derive(Zeroize, ZeroizeOnDrop)] is implemented on the underlying struct.
        pub type PrivateKey = crate::types::PrivateKey<K, L>;


        /// Public key specific to the target security parameter set that contains
        /// precomputed elements which improves verification performance.
        ///
        /// Implements the [`crate::traits::Verifier`] and [`crate::traits::SerDes`] traits.
        // Note: #[derive(Zeroize, ZeroizeOnDrop)] is implemented on the underlying struct.
        pub type PublicKey = crate::types::PublicKey<K, L>;


        // Note: (public) Signature is just a vanilla fixed-size byte array


        // ----- PRIMARY FUNCTIONS ---

        /// # Algorithm 1: `ML-DSA.KeyGen()` on page 17.
        /// Generates a public-private key pair specific to this security parameter set.
        ///
        /// This function utilizes the **default OS** random number generator. Within one attempt,
        /// key generation avoids branches on secret data. Sampling `s_1` and `s_2` in FIPS 204
        /// `ExpandS` (Algorithm 33) may repeat. The OS random number generator and `rho` (stored
        /// in the public key) are not treated as secret.
        ///
        /// **Output**: Public key struct and private key struct.
        ///
        /// # Errors
        /// Returns an error if the random number generator fails.
        ///
        /// # Examples
        /// ```rust
        /// # use std::error::Error;
        /// # fn main() -> Result<(), Box<dyn Error>> {
        /// # #[cfg(all(feature = "ml-dsa-44", feature = "default-rng"))] {
        /// use fips204::ml_dsa_44; // Could also be ml_dsa_65 or ml_dsa_87.
        /// use fips204::traits::{SerDes, Signer, Verifier};
        ///
        /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
        ///
        /// // Generate key pair and signature
        /// let (pk1, sk) = ml_dsa_44::try_keygen()?;  // Generate both public and secret keys
        /// let sig1 = sk.try_sign(&message, &[0])?;  // Use the secret key to generate a message signature
        /// # }
        /// # Ok(())}
        /// ```
        #[cfg(feature = "default-rng")]
        pub fn try_keygen() -> Result<(PublicKey, PrivateKey), &'static str> { KG::try_keygen() }


        /// # Algorithm 1: `ML-DSA.KeyGen()` on page 17.
        /// Generates a public and private key pair specific to this security parameter set.
        ///
        /// This function utilizes the **provided** random number generator. Within one attempt,
        /// key generation avoids branches on secret data. Sampling `s_1` and `s_2` in FIPS 204
        /// `ExpandS` (Algorithm 33) may repeat. The provided random number generator and `rho`
        /// (stored in the public key) are not treated as secret.
        ///
        /// **Output**: Public key struct and private key struct.
        ///
        /// # Errors
        /// Returns an error if the random number generator fails.
        ///
        /// # Examples
        /// ```rust
        /// # use std::error::Error;
        /// # fn main() -> Result<(), Box<dyn Error>> {
        /// # #[cfg(feature = "ml-dsa-44")] {
        /// use fips204::ml_dsa_44; // Could also be ml_dsa_65 or ml_dsa_87.
        /// use fips204::traits::{SerDes, Signer, Verifier};
        /// use rand_chacha::rand_core::SeedableRng;
        ///
        /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
        /// let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(123);
        ///
        /// // Generate key pair and signature
        /// let (pk1, sk) = ml_dsa_44::try_keygen_with_rng(&mut rng)?;  // Generate both public and secret keys
        /// let sig1 = sk.try_sign_with_rng(&mut rng, &message, &[0])?;  // Use the secret key to generate a message signature
        /// # }
        /// # Ok(())}
        /// ```
        pub fn try_keygen_with_rng(rng: &mut impl CryptoRngCore) -> Result<(PublicKey, PrivateKey), &'static str> {
            KG::try_keygen_with_rng(rng)
        }


        impl KeyGen for KG {
            type PrivateKey = PrivateKey;
            type PublicKey = PublicKey;


            /// # Algorithm 1 in `KeyGen` trait
            fn try_keygen_with_rng(rng: &mut impl CryptoRngCore) -> Result<(PublicKey, PrivateKey), &'static str> {
                let (pk, sk) = ml_dsa::key_gen::<CTEST, K, L, PK_LEN, SK_LEN>(rng, ETA)?;
                Ok((pk, sk))
            }

            /// # Algorithm 1 in `KeyGen` trait
            fn keygen_from_seed(xi: &[u8; 32]) -> (Self::PublicKey, Self::PrivateKey) {
                let (pk, sk) = ml_dsa::key_gen_internal::<CTEST, K, L, PK_LEN, SK_LEN>(ETA, xi);
                (pk, sk)
            }
        }


        impl Signer for PrivateKey {
            type Signature = [u8; SIG_LEN];
            type PublicKey = PublicKey;

            /// # Algorithm 2: `ML-DSA.Sign(sk, 𝑀 , ctx)` on page 18.
            /// Generates an ML-DSA signature.
            ///
            /// **Input**:  Implemented on private key struct,
            ///             message `𝑀 ∈ {0, 1}∗`,
            ///             context string `ctx` (a byte string of 255 or fewer bytes). <br>
            /// **Output**: Signature `𝜎 ∈ 𝔹𝜆/4+ℓ⋅32⋅(1+bitlen (𝛾1−1))+𝜔+𝑘`.
            ///
            /// # Errors
            /// Returns an error when the random number generator fails, the context is too long,
            /// or signing exceeds its attempt limit.
            fn try_sign_with_rng(
                &self, rng: &mut impl CryptoRngCore, message: &[u8], ctx: &[u8],
            ) -> Result<Self::Signature, &'static str> {
                self.try_sign_multipart_with_rng(rng,&[message],ctx)
            }

            fn try_sign_multipart_with_rng(
                &self, rng: &mut impl CryptoRngCore, messages: &[&[u8]], ctx: &[u8],
            ) -> Result<Self::Signature, &'static str>
            {
                // 1: if |ctx| > 255 then
                // 2:   return false
                // 3: end if
                helpers::ensure!(ctx.len() < 256, "ML-DSA.Sign: ctx too long");

                // 4:  (blank line in spec)

                // 5: rnd ← 𝔹^{32}     ▷ for the optional deterministic variant, substitute rnd ← {0}^32
                // 6: if rnd = NULL then
                // 7:   return ⊥    ▷ return an error indication if random bit generation failed
                // 8: end if
                // rnd is wiped when it goes out of scope (FIPS 204 §3.6.3)
                let mut rnd = zeroize::Zeroizing::new([0u8; 32]);
                rng.try_fill_bytes(&mut rnd[..]).map_err(|_| "ML-DSA.Sign: random number generator failed")?;

                // 9:  (blank line in spec)

                // 10: 𝑀 ′ ← BytesToBits(IntegerToBytes(0, 1) ∥ IntegerToBytes(|𝑐𝑡𝑥|, 1) ∥ 𝑐𝑡𝑥) ∥ 𝑀
                // Note: step 6 of sign_internal() is done here, as µ ← H(BytesToBits(tr)||𝑀′, 64)
                let mu = ml_dsa::mu(&[&self.tr, &[0u8], &[ctx.len().to_le_bytes()[0]], ctx],messages);

                // 11: 𝜎 ← ML-DSA.Sign_internal(𝑠𝑘, 𝑀 ′ , 𝑟𝑛𝑑)
                let sig = ml_dsa::sign_internal::<CTEST, K, L, LAMBDA_DIV4, SIG_LEN, SK_LEN, W1_LEN>(
                    BETA, GAMMA1, GAMMA2, OMEGA, TAU, &self, &mu, &rnd
                )?;

                // 12: return 𝜎
                Ok(sig)
            }


            /// # Algorithm 4: `HashML-DSA.Sign(𝑠𝑘, 𝑀 , 𝑐𝑡𝑥, PH)` on page 20.
            /// Generate a “pre-hash” ML-DSA signature.
            ///
            /// **Input**:  Implemented on private key struct,
            ///             hash of message `PH(𝑀) | 𝑀 ∈ {0, 1}∗`,
            ///             context string `ctx` (a byte string of 255 or fewer bytes),
            ///             a DER-encoded OID representing the pre-hash function `PH`. <br>
            /// **Output**: ML-DSA signature `𝜎 ∈ 𝔹^{𝜆/4+ℓ⋅32⋅(1+bitlen(𝛾1 −1))+𝜔+𝑘}`.
            ///
            /// # Errors
            /// Returns an error when the random number generator fails, the context is too long,
            /// the OID is not DER encoded, the digest length does not match a [`pre_hash`] OID
            /// or exceeds 1024 bytes, or signing exceeds its attempt limit.
            fn try_hash_sign_with_rng(
                &self, rng: &mut impl CryptoRngCore, hash: &[u8], ctx: &[u8], hash_oid: &[u8],
            ) -> Result<Self::Signature, &'static str> {
                // 1: if |ctx| > 255 then
                // 2:   return ⊥    ▷ return an error indication if the context string is too long
                // 3: end if
                helpers::ensure!(ctx.len() < 256, "HashML-DSA.Sign: ctx too long");
                // The OID must be DER, and the digest must fit it. Checked before drawing randomness.
                crate::check_pre_hash(hash, hash_oid)?;

                // 4:  (blank line in spec)

                // 5: rnd ← 𝔹^{32}     ▷ for the optional deterministic variant, substitute rnd ← {0}^32
                // 6: if rnd = NULL then
                // 7:   return ⊥    ▷ return an error indication if random bit generation failed
                // 8: end if
                // rnd is wiped when it goes out of scope (FIPS 204 §3.6.3)
                let mut rnd = zeroize::Zeroizing::new([0u8; 32]);
                rng.try_fill_bytes(&mut rnd[..]).map_err(|_| "HashML-DSA.Sign: random number generator failed")?;

                // 9:  (blank line in spec)
                // steps 10-22 are performed outside of this module

                // 23: 𝑀 ′ ← BytesToBits(IntegerToBytes(1, 1) ∥ IntegerToBytes(|𝑐𝑡𝑥|, 1) ∥ 𝑐𝑡𝑥 ∥ OID ∥ PH𝑀 )
                // Note: step 6 of sign_internal() is done here, as µ ← H(BytesToBits(tr)||𝑀′, 64)
                let mu = ml_dsa::mu(&[&self.tr, &[1u8], &[ctx.len().to_le_bytes()[0]], ctx, hash_oid],&[hash]);

                // 24: 𝜎 ← ML-DSA.Sign_internal(𝑠𝑘, 𝑀 ′ , 𝑟𝑛𝑑)
                let sig = ml_dsa::sign_internal::<CTEST, K, L, LAMBDA_DIV4, SIG_LEN, SK_LEN, W1_LEN>(
                    BETA, GAMMA1, GAMMA2, OMEGA, TAU, &self, &mu, &rnd
                )?;

                // 25: return 𝜎
                Ok(sig)
            }


            // Documented in traits.rs
            #[allow(clippy::cast_lossless)]
            fn get_public_key(&self) -> Self::PublicKey {
                ml_dsa::private_to_public_key(&self)
            }
        }


        impl Verifier for PublicKey {
            type Signature = [u8; SIG_LEN];

            /// # Algorithm 3: `ML-DSA.Verify(pk, 𝑀, 𝜎, ctx)` on page 18.
            /// Verifies a signature 𝜎 for a message 𝑀.
            ///
            /// **Input**:  Implemented on public key struct,
            ///             message `𝑀 ∈ {0, 1}∗`,
            ///             signature `𝜎 ∈ 𝔹^{𝜆/4+ℓ⋅32⋅(1+bitlen(𝛾1−1))+𝜔+𝑘}`,
            ///             context string `ctx` (a byte string of 255 or fewer bytes). <br>
            /// **Output**: Boolean.
            fn verify(&self, message: &[u8], sig: &Self::Signature, ctx: &[u8]) -> bool {self.verify_multipart(&[message],sig,ctx)}

            /// # Algorithm 3: `ML-DSA.Verify(pk, 𝑀, 𝜎, ctx)` on page 18.
            /// for multipart message.
            fn verify_multipart(&self, messages: &[&[u8]], sig: &Self::Signature, ctx: &[u8]) -> bool {
                    // 1: if |ctx| > 255 then
                    // 2:   return ⊥    ▷ return an error indication if the context string is too long
                    // 3: end if
                    if ctx.len() > 255 {
                        return false;
                    };

                    // 4:  (blank line in spec)

                    // 5: 𝑀′ ← BytesToBits(IntegerToBytes(0, 1) ∥ IntegerToBytes(|ctx|, 1) ∥ ctx) ∥ 𝑀
                    // Note: step 7 of verify_internal() is done here, as µ ← H(BytesToBits(tr)||𝑀′, 64)
                    let mu = ml_dsa::mu(&[&self.tr, &[0u8], &[ctx.len().to_le_bytes()[0]], ctx],messages);

                    // 6: return ML-DSA.Verify_internal(pk, 𝑀′, 𝜎)
                    ml_dsa::verify_internal::<CTEST, K, L, LAMBDA_DIV4, PK_LEN, SIG_LEN, W1_LEN>(
                        BETA, GAMMA1, GAMMA2, OMEGA, TAU, &self, &mu, &sig
                    )
                }

                /// # Algorithm 5: `HashML-DSA.Verify(pk, 𝑀, 𝜎, ctx, PH)` on page 21.
                /// Verifies a pre-hash HashML-DSA signature.
                ///
                /// **Input**:  Implemented on public key struct,
                ///             hash of message `PH(𝑀) | 𝑀 ∈ {0, 1}∗`,
                ///             signature `𝜎 ∈ 𝔹^{𝜆/4+ℓ⋅32⋅(1+bitlen(𝛾1 −1))+𝜔+𝑘}`,
                ///             context string `ctx` (a byte string of 255 or fewer bytes),
                ///             a DER-encoded OID representing the pre-hash function `PH`. <br>
                /// **Output**: Boolean.
                fn hash_verify(&self, hash: &[u8], sig: &Self::Signature, ctx: &[u8], hash_oid: &[u8]) -> bool {
                    // 1: if |ctx| > 255 then
                    // 2:   return ⊥    ▷ return an error indication if the context string is too long
                    // 3: end if
                    if ctx.len() > 255 {
                        return false;
                    };
                    // Same checks as HashML-DSA.Sign: a DER OID, and a digest that fits it.
                    if crate::check_pre_hash(hash, hash_oid).is_err() {
                        return false;
                    }

                    // 4:  (blank line in spec)
                    // steps 5-18 are performed outside of this module.

                    // 18: 𝑀′ ← BytesToBits(IntegerToBytes(1, 1) ∥ IntegerToBytes(|ctx|, 1) ∥ ctx ∥ OID ∥ PH𝑀 )
                    // Note: step 7 of verify_internal() is done here, as µ ← H(BytesToBits(tr)||𝑀′, 64)
                    let mu = ml_dsa::mu(&[&self.tr, &[1u8], &[ctx.len().to_le_bytes()[0]], ctx, hash_oid],&[hash]);

                    // 19: return ML-DSA.Verify_internal(𝑝𝑘, 𝑀′ , 𝜎)
                    ml_dsa::verify_internal::<CTEST, K, L, LAMBDA_DIV4, PK_LEN, SIG_LEN, W1_LEN>(
                        BETA, GAMMA1, GAMMA2, OMEGA, TAU, &self, &mu, &sig
                    )
                }
            }


            // ----- SUPPORT FOR THE NIST ACVP INTERNAL TEST GROUPS ---

            #[cfg(feature = "acvp-internal")]
            impl PrivateKey {
                /// Algorithm 7 `ML-DSA.Sign_internal(sk, 𝑀′, rnd)`: sign a caller-formatted 𝑀′.
                /// With `hedged` false, `rnd` is {0}^32 and `rng` is not used.
                ///
                /// Hidden from the docs and not part of [`crate::traits::Signer`]. The NIST internal
                /// groups in `tests/nist_vectors` call this hook. `cargo test --test` does not set
                /// `cfg(test)` on this library, so the crate's tests enable the `acvp-internal`
                /// feature through a dev-dependency on the crate itself.
                ///
                /// # Errors
                /// Returns an error when the random number generator fails.
                #[deprecated = "Hook for the NIST ACVP internal test groups; do not use elsewhere"]
                #[doc(hidden)]
                pub fn sign_internal(
                    &self, rng: &mut impl CryptoRngCore, m: &[u8], hedged: bool,
                ) -> Result<[u8; SIG_LEN], &'static str> {
                    // 6: µ ← H(BytesToBits(tr)||𝑀′, 64)
                    let mu = ml_dsa::mu(&[&self.tr],&[m]);
                    #[allow(deprecated)]
                    self.sign_mu(rng, &mu, hedged)
                }

                /// Algorithm 7 from step 7 on, with the message representative µ given by the
                /// caller (the NIST `externalMu` groups). See [`PrivateKey::sign_internal`].
                ///
                /// # Errors
                /// Returns an error when the random number generator fails.
                #[deprecated = "Hook for the NIST ACVP internal test groups; do not use elsewhere"]
                #[doc(hidden)]
                pub fn sign_mu(
                    &self, rng: &mut impl CryptoRngCore, mu: &[u8; 64], hedged: bool,
                ) -> Result<[u8; SIG_LEN], &'static str> {
                    // rnd is wiped when it goes out of scope (FIPS 204 §3.6.3)
                    let mut rnd = zeroize::Zeroizing::new([0u8; 32]);
                    if hedged {
                        rng.try_fill_bytes(&mut rnd[..])
                        .map_err(|_| "ML-DSA.Sign_internal: random number generator failed")?;
                    }
                    ml_dsa::sign_internal::<CTEST, K, L, LAMBDA_DIV4, SIG_LEN, SK_LEN, W1_LEN>(
                        BETA, GAMMA1, GAMMA2, OMEGA, TAU, &self, mu, &rnd
                    )
                }
            }


            #[cfg(feature = "acvp-internal")]
            impl PublicKey {
                /// Algorithm 8 `ML-DSA.Verify_internal(pk, 𝑀′, 𝜎)`: verify a caller-formatted 𝑀′.
                ///
                /// See [`PrivateKey::sign_internal`].
                #[deprecated = "Hook for the NIST ACVP internal test groups; do not use elsewhere"]
                #[doc(hidden)]
                #[must_use]
                pub fn verify_internal(&self, m: &[u8], sig: &[u8; SIG_LEN]) -> bool {
                    // 7: µ ← H(BytesToBits(tr)||𝑀′, 64)
                    let mu = ml_dsa::mu(&[&self.tr],&[m]);
                    #[allow(deprecated)]
                    self.verify_mu(&mu, sig)
                }

                /// Algorithm 8 from step 8 on, with the message representative µ given by the
                /// caller (the NIST `externalMu` groups). See [`PrivateKey::sign_internal`].
                #[deprecated = "Hook for the NIST ACVP internal test groups; do not use elsewhere"]
                #[doc(hidden)]
                #[must_use]
                pub fn verify_mu(&self, mu: &[u8; 64], sig: &[u8; SIG_LEN]) -> bool {
                    ml_dsa::verify_internal::<CTEST, K, L, LAMBDA_DIV4, PK_LEN, SIG_LEN, W1_LEN>(
                        BETA, GAMMA1, GAMMA2, OMEGA, TAU, &self, mu, sig
                    )
                }
            }


            // ----- SERIALIZATION AND DESERIALIZATION ---

            impl SerDes for PrivateKey {
                type ByteArray = [u8; SK_LEN];


                fn try_from_bytes(sk: Self::ByteArray) -> Result<Self, &'static str> {
                    let esk = ml_dsa::expand_private::<K, L, SK_LEN>(ETA, &sk)?;
                    Ok(esk)
                }


                fn into_bytes(self) -> Self::ByteArray {
                    // Extract the pre-computes
                    let PrivateKey {rho, cap_k, tr, s_1_hat_mont: s_hat_1_mont, s_2_hat_mont: s_hat_2_mont, t_0_hat_mont: t_hat_0_mont, ..} = &self;

                    // mont->norm each n coeff, of L entries of T, then inverse NTT
                    let s_1: [types::R; L] = ntt::inv_ntt(
                        &core::array::from_fn(|l|
                            types::T(core::array::from_fn(|n|
                                helpers::mont_reduce(i64::from(s_hat_1_mont[l].0[n]))))));
                                // correct each coeff such that they are centered around 0
                                let s_1: [types::R; L] =
                                core::array::from_fn(|l|
                                    types::R(core::array::from_fn(|n|
                                        if s_1[l].0[n] > (Q / 2) {s_1[l].0[n] - Q} else {s_1[l].0[n]})));

                                        let s_2: [types::R; K] = ntt::inv_ntt(
                                            &core::array::from_fn(|k|
                                                types::T(core::array::from_fn(|n|
                                                    helpers::mont_reduce(i64::from(s_hat_2_mont[k].0[n]))))));
                                                    let s_2: [types::R; K] =
                                                    core::array::from_fn(|k|
                                                        types::R(core::array::from_fn(|n|
                                                            if s_2[k].0[n] > (Q / 2) {s_2[k].0[n] - Q} else {s_2[k].0[n]})));


                                                            let t_0: [types::R; K] = ntt::inv_ntt(
                                                                &core::array::from_fn(|k|
                                                                    types::T(core::array::from_fn(|n|
                                                                        helpers::mont_reduce(i64::from(t_hat_0_mont[k].0[n]))))));
                                                                        let t_0: [types::R; K] =
                                                                        core::array::from_fn(|k|
                                                                            types::R(core::array::from_fn(|n|
                                                                                if t_0[k].0[n] > (Q / 2) {t_0[k].0[n] - Q} else {t_0[k].0[n]})));

                                                                                // Encode and return
                                                                                encodings::sk_encode::<K, L, SK_LEN>(ETA, rho, cap_k, tr, &s_1, &s_2, &t_0)
                                                                            }
                                                                        }


                                                                        impl SerDes for PublicKey {
                                                                            type ByteArray = [u8; PK_LEN];


                                                                            fn try_from_bytes(pk: Self::ByteArray) -> Result<Self, &'static str> {
                                                                                let epk = ml_dsa::expand_public(&pk)?;
                                                                                Ok(epk)

                                                                            }


                                                                            fn into_bytes(self) -> Self::ByteArray {
                                                                                // Extract the pre-computes
                                                                                let PublicKey {rho, tr: _tr, t1_d2_hat_mont} = &self;

                                                                                // reconstruct t1_d2 then t1
                                                                                let t1_d2: [types::R; K] = ntt::inv_ntt(
                                                                                    &core::array::from_fn(|k|
                                                                                        types::T(core::array::from_fn(|n|
                                                                                            helpers::mont_reduce(i64::from(t1_d2_hat_mont[k].0[n]))))));

                                                                                            let t1: [types::R; K] = core::array::from_fn(|k|
                                                                                                types::R(core::array::from_fn(|n|
                                                                                                    t1_d2[k].0[n] >> D)));

                                                                                                    encodings::pk_encode(rho, &t1)
                                                                                                }
                                                                                            }


                                                                                            #[cfg(test)]
                                                                                            mod tests {
                                                                                                use super::*;
                                                                                                use rand_chacha::rand_core::SeedableRng;
                                                                                                use crate::types::pre_hash;
                                                                                                use sha2::{Digest, Sha256, Sha512};
                                                                                                use sha3::{Shake128,digest::{Update,ExtendableOutput,XofReader}};

                                                                                                fn digest(message: &[u8], hash_oid: &[u8], hash: &mut [u8; 64]) -> Result<usize, &'static str>  {
                                                                                                    // FIXME: should use match, but i can't get match to
                                                                                                    // work with a [u8] Scrutinee and a [u8; 11] MatchArm,
                                                                                                    // so fall back to using if/else
                                                                                                    if *hash_oid == pre_hash::SHA2_256 {
                                                                                                        let mut hasher = Sha256::new();
                                                                                                        Digest::update(&mut hasher, message);
                                                                                                        hash[0..32].copy_from_slice(&hasher.finalize());
                                                                                                        Ok(32)
                                                                                                    } else if *hash_oid == pre_hash::SHA2_512 {
                                                                                                        let mut hasher = Sha512::new();
                                                                                                        Digest::update(&mut hasher, message);
                                                                                                        hash.copy_from_slice(&hasher.finalize());
                                                                                                        Ok(64)
                                                                                                    } else if *hash_oid == pre_hash::SHAKE_128 {
                                                                                                        let mut hasher = Shake128::default();
                                                                                                        hasher.update(message);
                                                                                                        let mut reader = hasher.finalize_xof();
                                                                                                        reader.read(&mut hash[0..32]);
                                                                                                        Ok(32)
                                                                                                    } else {
                                                                                                        Err("Did not recognize hash_oid")
                                                                                                    }
                                                                                                }

                                                                                                #[test]
                                                                                                fn smoke_test() {
                                                                                                    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(123);
                                                                                                    let message1 = [0u8, 1, 2, 3, 4, 5, 6, 7];
                                                                                                    let message2 = [7u8, 7, 7, 7, 7, 7, 7, 7];

                                                                                                    // A few iterations. The ACVP vectors cover these paths at length.
                                                                                                    for _i in 0..4 {
                                                                                                        let (pk, sk) = try_keygen_with_rng(&mut rng).unwrap();
                                                                                                        let sig = sk.try_sign_with_rng(&mut rng, &message1, &[]).unwrap();
                                                                                                        assert!(pk.verify(&message1, &sig, &[]));
                                                                                                        assert!(!pk.verify(&message2, &sig, &[]));
                                                                                                        for ph in [pre_hash::SHA2_256, pre_hash::SHA2_512, pre_hash::SHAKE_128] {
                                                                                                            let mut hash = [ 0u8;64];
                                                                                                            let hashlen = digest(&message1, &ph, &mut hash).unwrap();
                                                                                                            let sig = sk.try_hash_sign_with_rng(&mut rng, &hash[0..hashlen], &[], &ph).unwrap();
                                                                                                            let v1 = pk.hash_verify(&hash[0..hashlen], &sig, &[], &ph);
                                                                                                            assert!(v1);
                                                                                                        }
                                                                                                        assert_eq!(pk.clone().into_bytes(), sk.get_public_key().into_bytes());
                                                                                                    }

                                                                                                    // `try_keygen` / `try_sign` / `try_hash_sign` need the OS RNG. The cross
                                                                                                    // job builds without `default-rng`.
                                                                                                    #[cfg(feature = "default-rng")]
                                                                                                    {
                                                                                                        let (pk, sk) = try_keygen().unwrap();
                                                                                                        let sig = sk.try_sign(&message1, &[]).unwrap();
                                                                                                        assert!(pk.verify(&message1, &sig, &[]));
                                                                                                        assert!(!pk.verify(&message2, &sig, &[]));
                                                                                                        assert!(!pk.verify(&message1, &sig, &[0u8; 257]));
                                                                                                        assert!(sk.try_sign(&message1, &[0u8; 257]).is_err());

                                                                                                        for ph in [pre_hash::SHA2_256, pre_hash::SHA2_512, pre_hash::SHAKE_128] {
                                                                                                            let mut hash = [ 0u8;64];
                                                                                                            let hashlen = digest(&message1, &ph, &mut hash).unwrap();
                                                                                                            let sig = sk.try_hash_sign(&hash[0..hashlen], &[], &ph).unwrap();
                                                                                                            let v2 = pk.hash_verify(&hash[0..hashlen], &sig, &[], &ph);
                                                                                                            assert!(v2);
                                                                                                            assert!(sk.try_hash_sign(&hash[0..hashlen], &[], &[]).is_err());
                                                                                                            assert!(!pk.hash_verify(&hash[0..hashlen], &sig, &[], &[]));
                                                                                                        }
                                                                                                        let too_long = [0u8; crate::MAX_PREHASH_LEN + 1];
                                                                                                        assert!(sk.try_hash_sign(&too_long, &[], &pre_hash::SHA2_256).is_err());
                                                                                                        assert!(!pk.hash_verify(&too_long, &sig, &[], &pre_hash::SHA2_256));
                                                                                                        assert_eq!(pk.clone().into_bytes(), sk.get_public_key().into_bytes());
                                                                                                    }

                                                                                                    let (pk, sk) = KG::keygen_from_seed(&[0x11u8; 32]);
                                                                                                    let sig = sk.try_sign_with_seed(&[12u8; 32], &message1, &[]).unwrap();
                                                                                                    assert!(pk.verify(&message1, &sig, &[]));
                                                                                                    let mut hash = [ 0u8; 64 ];
                                                                                                    if let Ok(hashlen) = digest(&message1, &pre_hash::SHA2_256, &mut hash) {
                                                                                                        let sig = sk.try_hash_sign_with_seed(&[34u8; 32], &hash[0..hashlen], &[], &pre_hash::SHA2_256).unwrap();
                                                                                                        assert!(pk.hash_verify(&hash[0..hashlen], &sig, &[], &pre_hash::SHA2_256));
                                                                                                    }

                                                                                                    let pk_bytes = pk.into_bytes();
                                                                                                    if pk_bytes.len() == 1312 { assert_eq!(pk_bytes[0], 197) }
                                                                                                    if pk_bytes.len() == 1952 { assert_eq!(pk_bytes[0], 177) }
                                                                                                    if pk_bytes.len() == 2592 { assert_eq!(pk_bytes[0], 16) }

                                                                                                    #[cfg(feature = "dudect")]
                                                                                                    #[allow(deprecated)] {
                                                                                                        assert!(dudect_keygen_sign_with_rng(&mut rng, &[0]).is_ok())
                                                                                                    }
                                                                                                }
                                                                                            }


                                                                                            // ----- SUPPORT FOR DUDECT CONSTANT TIME MEASUREMENTS ---

                                                                                            /// This function supports the dudect constant-time measurement framework, and
                                                                                            /// is only exposed with the `dudect` feature is enabled.
                                                                                            ///
                                                                                            /// # Errors
                                                                                            /// Returns an error when the random number generator fails; propagates internal errors.
                                                                                            #[deprecated = "Function for constant-time testing; do not use elsewhere"]
                                                                                            #[doc(hidden)]
                                                                                            #[cfg(feature = "dudect")]
                                                                                            pub fn dudect_keygen_sign_with_rng(
                                                                                                rng: &mut impl CryptoRngCore, message: &[u8],
                                                                                            ) -> Result<[u8; SIG_LEN], &'static str> {
                                                                                                let (_pk, sk) = ml_dsa::key_gen::<true, K, L, PK_LEN, SK_LEN>(rng, ETA)?;
                                                                                                // rnd is wiped when it goes out of scope (FIPS 204 §3.6.3)
                                                                                                let mut rnd = zeroize::Zeroizing::new([0u8; 32]);
                                                                                                rng.try_fill_bytes(&mut rnd[..]).map_err(|_| "Random number generator failed")?;
                                                                                                // Pure ML-DSA framing of `message` with an empty context
                                                                                                let mu = ml_dsa::mu(&[&sk.tr, &[0u8], &[0u8]],&[message]);
                                                                                                ml_dsa::sign_internal::<true, K, L, LAMBDA_DIV4, SIG_LEN, SK_LEN, W1_LEN>(
                                                                                                    BETA, GAMMA1, GAMMA2, OMEGA, TAU, &sk, &mu, &rnd
                                                                                                )
                                                                                            }
                                                                                        };
                                                                                    }

/// # Functionality for the **ML-DSA-44** security parameter set.
///
/// This includes specific sizes for the
/// public key, secret key, and signature along with a number of internal constants. The ML-DSA-44
/// parameter set is claimed to be in security strength category 2.
///
/// **1)** The basic usage is for an originator to start with the [`ml_dsa_44::try_keygen`] function below to
/// generate both [`ml_dsa_44::PublicKey`] and [`ml_dsa_44::PrivateKey`] structs. The resulting
/// [`ml_dsa_44::PrivateKey`] struct implements the [`traits::Signer`] trait which supplies a variety of
/// functions to sign byte-array messages, such as [`traits::Signer::try_sign()`].
///
/// **2)** Both of the `PrivateKey` and `PublicKey` structs implement the [`traits::SerDes`] trait.
/// The originator utilizes the [`traits::SerDes::into_bytes()`] functions to serialize the structs
/// into byte-arrays for storage and/or transmission, similar to the message. Upon retrieval and/or receipt,
/// the remote party utilizes the [`traits::SerDes::try_from_bytes()`] functions to deserialize the
/// byte-arrays into structs.
///
/// **3)** Finally, the remote party uses the [`traits::Verifier::verify()`] function implemented on the
/// [`ml_dsa_44::PublicKey`] struct to verify the message with the `Signature` byte array.
///
/// See the top-level [crate] documentation for example code that implements the above flow.
#[cfg(feature = "ml-dsa-44")]
pub mod ml_dsa_44 {
    const TAU: i32 = 39;
    const LAMBDA: usize = 128;
    const GAMMA1: i32 = 1 << 17;
    const GAMMA2: i32 = (Q - 1) / 88;
    const K: usize = 4;
    const L: usize = 4;
    const ETA: i32 = 2;
    const OMEGA: i32 = 80;
    /// Private (secret) key length in bytes.
    pub const SK_LEN: usize = 2560;
    /// Public key length in bytes.
    pub const PK_LEN: usize = 1312;
    /// Signature length in bytes.
    pub const SIG_LEN: usize = 2420;

    functionality!();
}

/// # Functionality for the **ML-DSA-65** security parameter set.
///
/// This includes specific sizes for the
/// public key, secret key, and signature along with a number of internal constants. The ML-DSA-65
/// parameter set is claimed to be in security strength category 3.
///
/// **1)** The basic usage is for an originator to start with the [`ml_dsa_65::try_keygen`] function below to
/// generate both [`ml_dsa_65::PublicKey`] and [`ml_dsa_65::PrivateKey`] structs. The resulting
/// [`ml_dsa_65::PrivateKey`] struct implements the [`traits::Signer`] trait which supplies a variety of
/// functions to sign byte-array messages, such as [`traits::Signer::try_sign()`].
///
/// **2)** Both of the `PrivateKey` and `PublicKey` structs implement the [`traits::SerDes`] trait.
/// The originator utilizes the [`traits::SerDes::into_bytes()`] functions to serialize the structs
/// into byte-arrays for storage and/or transmission, similar to the message. Upon retrieval and/or receipt,
/// the remote party utilizes the [`traits::SerDes::try_from_bytes()`] functions to deserialize the
/// byte-arrays into structs.
///
/// **3)** Finally, the remote party uses the [`traits::Verifier::verify()`] function implemented on the
/// [`ml_dsa_65::PublicKey`] struct to verify the message with the `Signature` byte array.
#[cfg(feature = "ml-dsa-65")]
pub mod ml_dsa_65 {
    const TAU: i32 = 49;
    const LAMBDA: usize = 192;
    const GAMMA1: i32 = 1 << 19;
    const GAMMA2: i32 = (Q - 1) / 32;
    const K: usize = 6;
    const L: usize = 5;
    const ETA: i32 = 4;
    const OMEGA: i32 = 55;
    /// Private (secret) key length in bytes.
    pub const SK_LEN: usize = 4032;
    /// Public key length in bytes.
    pub const PK_LEN: usize = 1952;
    /// Signature length in bytes.
    pub const SIG_LEN: usize = 3309;

    functionality!();
}

/// # Functionality for the **ML-DSA-87** security parameter set.
///
/// This includes specific sizes for the
/// public key, secret key, and signature along with a number of internal constants. The ML-DSA-87
/// parameter set is claimed to be in security strength category 5.
///
/// **1)** The basic usage is for an originator to start with the [`ml_dsa_87::try_keygen`] function below to
/// generate both [`ml_dsa_87::PublicKey`] and [`ml_dsa_87::PrivateKey`] structs. The resulting
/// [`ml_dsa_87::PrivateKey`] struct implements the [`traits::Signer`] trait which supplies a variety of
/// functions to sign byte-array messages, such as [`traits::Signer::try_sign()`].
///
/// **2)** Both of the `PrivateKey` and `PublicKey` structs implement the [`traits::SerDes`] trait.
/// The originator utilizes the [`traits::SerDes::into_bytes()`] functions to serialize the structs
/// into byte-arrays for storage and/or transmission, similar to the message. Upon retrieval and/or receipt,
/// the remote party utilizes the [`traits::SerDes::try_from_bytes()`] functions to deserialize the
/// byte-arrays into structs.
///
/// **3)** Finally, the remote party uses the [`traits::Verifier::verify()`] function implemented on the
/// [`ml_dsa_87::PublicKey`] struct to verify the message with the `Signature` byte array.
#[cfg(feature = "ml-dsa-87")]
pub mod ml_dsa_87 {
    const TAU: i32 = 60;
    const LAMBDA: usize = 256;
    const GAMMA1: i32 = 1 << 19;
    const GAMMA2: i32 = (Q - 1) / 32;
    const K: usize = 8;
    const L: usize = 7;
    const ETA: i32 = 2;
    const OMEGA: i32 = 75;
    /// Private (secret) key length in bytes.
    pub const SK_LEN: usize = 4896;
    /// Public key length in bytes.
    pub const PK_LEN: usize = 2592;
    /// Signature length in bytes.
    pub const SIG_LEN: usize = 4627;

    functionality!();
}
