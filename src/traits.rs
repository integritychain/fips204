//! Public traits for key generation, signing, verification, and serialization.

#[cfg(feature = "default-rng")]
use rand_core::OsRng;
use rand_core::{CryptoRng, CryptoRngCore, RngCore};


// The traits below are sealed: code outside this crate can use them, but cannot implement them, so
// a later release can add a method to one without breaking anyone.
pub(crate) mod sealed {
    pub trait Sealed {}
}


/// The `KeyGen` trait defines methods for generating public and private key pairs.
///
/// Keep the result where it is returned and borrow the private key from it, as in the examples: a
/// move, for example by `?` or `unwrap()`, can leave a copy of the key behind that nothing wipes.
///
/// This trait is sealed: it cannot be implemented outside this crate.
pub trait KeyGen: sealed::Sealed {
    /// The public key type for this security parameter set (used for verification).
    type PublicKey;

    /// The private key type for this security parameter set (used for signing).
    type PrivateKey;


    /// Generates a public and private key pair specific to this security parameter set.
    /// This function utilizes the **OS default** random number generator. Within one attempt,
    /// key generation avoids source-level branches on secret data. Sampling `s_1` and `s_2` in FIPS 204
    /// `ExpandS` (Algorithm 33) may repeat. The OS random number generator and `rho` (stored
    /// in the public key) are not treated as secret.
    ///
    /// # Errors
    /// Returns an error when the random number generator fails.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(all(feature = "ml-dsa-44", feature = "default-rng"))] {
    /// use fips204::ml_dsa_44; // Could also be ml_dsa_65 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    ///
    /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
    ///
    /// // Generate key pair and signature
    /// let keys = ml_dsa_44::KG::try_keygen(); // Generate both public and secret keys
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let sig = sk.try_sign(&message, &[])?; // Use the secret key to generate a message signature
    /// # }
    /// # Ok(())}
    /// ```
    #[cfg(feature = "default-rng")]
    fn try_keygen() -> Result<(Self::PublicKey, Self::PrivateKey), &'static str> {
        Self::try_keygen_with_rng(&mut SystemRng)
    }


    /// Generates a public and private key pair specific to this security parameter set.
    /// This function utilizes the **provided** random number generator. Within one attempt,
    /// key generation avoids source-level branches on secret data. Sampling `s_1` and `s_2` in FIPS 204
    /// `ExpandS` (Algorithm 33) may repeat. The provided random number generator and `rho`
    /// (stored in the public key) are not treated as secret.
    ///
    /// # Errors
    /// Returns an error when the random number generator fails.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(feature = "ml-dsa-44")] {
    /// use fips204::ml_dsa_44; // Could also be ml_dsa_65 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    /// use rand_chacha::rand_core::SeedableRng;
    ///
    /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
    /// let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(123);
    ///
    /// // Generate key pair and signature
    /// let keys = ml_dsa_44::KG::try_keygen_with_rng(&mut rng);  // Generate both public and secret keys
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let sig = sk.try_sign_with_rng(&mut rng, &message, &[])?;  // Use the secret key to generate a message signature
    /// # }
    /// # Ok(())}
    /// ```
    fn try_keygen_with_rng(
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self::PublicKey, Self::PrivateKey), &'static str>;


    /// Generates a public and private key pair specific to this security parameter set
    /// based on a provided seed. <br>
    /// Within one attempt, key generation avoids source-level branches on secret data. Sampling `s_1` and
    /// `s_2` in FIPS 204 `ExpandS` (Algorithm 33) may repeat. `rho`, stored in the public key,
    /// is not treated as secret.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(feature = "ml-dsa-44")] {
    /// use fips204::ml_dsa_44; // Could also be ml_dsa_65 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, Signer, Verifier};
    ///
    /// // Example seed (in production, draw 32 bytes from a CSPRNG)
    /// let xi = [0u8; 32];
    /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
    ///
    /// // Generate key pair from the seed, then form a deterministic signature
    /// let (pk, sk) = &ml_dsa_44::KG::keygen_from_seed(&xi);
    /// let sig = sk.try_sign_with_seed(&[0u8; 32], &message, &[])?;
    ///
    /// let res = pk.verify(&message, &sig, &[]);
    /// assert!(res); // Signature accepted
    /// # }
    /// # Ok(())}
    /// ```
    #[must_use]
    fn keygen_from_seed(xi: &[u8; 32]) -> (Self::PublicKey, Self::PrivateKey);
}


/// The Signer trait is implemented for the `PrivateKey` struct on each of the security parameter sets.
///
/// `ctx` is the FIPS 204 context string, at most 255 bytes. Pass `&[]` unless your protocol defines
/// one. It is signed with the message, so verification needs the same `ctx`.
///
/// This trait is sealed: it cannot be implemented outside this crate.
pub trait Signer: sealed::Sealed {
    /// The signature is specific to the chosen security parameter set, e.g., ml-dsa-44, ml-dsa-65 or ml-dsa-87
    type Signature;

    /// The public key that corresponds to the private/secret key
    type PublicKey;


    /// Attempt to sign the given message, returning a digital signature on success, or an error if
    /// something went wrong. This function utilizes the **OS default** random number generator.
    /// Within one attempt, signing avoids source-level branches on secret data. The rejection loop in
    /// FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may repeat, so the number of attempts is
    /// not constant. The OS random number generator and `rho` (stored in the public key) are
    /// not treated as secret.
    ///
    /// # Errors
    /// Returns an error when the random number generator fails or the `ctx` is longer than 255 bytes,
    /// or when signing exceeds its attempt limit (FIPS 204 Appendix C); propagates internal errors.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(all(feature = "ml-dsa-65", feature = "default-rng"))] {
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    ///
    /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
    ///
    /// // Generate key pair and signature
    /// let keys = ml_dsa_65::KG::try_keygen(); // Generate both public and secret keys
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let sig = sk.try_sign(&message, &[])?; // Use the secret key to generate a message signature
    /// let v = pk.verify(&message, &sig, &[]); // Use the public to verify message signature
    /// assert!(v);
    /// # }
    /// # Ok(())}
    /// ```
    #[cfg(feature = "default-rng")]
    fn try_sign(&self, message: &[u8], ctx: &[u8]) -> Result<Self::Signature, &'static str> {
        self.try_sign_with_rng(&mut SystemRng, message, ctx)
    }


    /// Attempt to sign the given message, returning a digital signature on success, or an error if
    /// something went wrong. This function utilizes the **provided** random number generator.
    /// Within one attempt, signing avoids source-level branches on secret data. The rejection loop in
    /// FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may repeat, so the number of attempts is
    /// not constant. The provided random number generator and `rho` (stored in the public key)
    /// are not treated as secret.
    ///
    /// # Errors
    /// Returns an error when the random number generator fails or the `ctx` is longer than 255 bytes,
    /// or when signing exceeds its attempt limit (FIPS 204 Appendix C); propagates internal errors.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(feature = "ml-dsa-65")] {
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    /// use rand_chacha::rand_core::SeedableRng;
    ///
    /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
    /// let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(123);
    ///
    /// // Generate key pair and signature
    /// let keys = ml_dsa_65::KG::try_keygen_with_rng(&mut rng);  // Generate both public and secret keys
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let sig = sk.try_sign_with_rng(&mut rng, &message, &[])?;  // Use the secret key to generate a message signature
    /// let v = pk.verify(&message, &sig, &[]); // Use the public to verify message signature
    /// assert!(v);
    /// # }
    /// # Ok(())}
    /// ```
    fn try_sign_with_rng(
        &self, rng: &mut impl CryptoRngCore, message: &[u8], ctx: &[u8],
    ) -> Result<Self::Signature, &'static str> {
        self.try_multipart_sign_with_rng(rng, &[message], ctx)
    }


    /// Attempt to sign the given message, returning a digital signature on success, or an error if
    /// something went wrong. This function utilizes the **provided seed to support (less common)
    /// deterministic signatures**. Within one attempt, signing avoids source-level branches on secret data.
    /// The rejection loop in FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may repeat, so the
    /// number of attempts is not constant. `rho`, stored in the public key, is not treated as secret.
    /// A fixed seed, such as all zeros, makes signing deterministic, which FIPS 204 (section 3.4)
    /// advises against where side-channel or fault attacks are a concern.
    ///
    /// # Errors
    /// Returns an error when the `ctx` is longer than 255 bytes, or when signing exceeds its
    /// attempt limit (FIPS 204 Appendix C); propagates internal errors.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(feature = "ml-dsa-65")] {
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    /// use rand_chacha::rand_core::SeedableRng;
    ///
    /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
    /// let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(123);
    ///
    /// // Generate key pair and signature
    /// let keys = ml_dsa_65::KG::try_keygen_with_rng(&mut rng);  // Generate both public and secret keys
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let sig = sk.try_sign_with_seed(&[0u8;32], &message, &[])?;  // Use the secret key to generate a message signature
    /// let v = pk.verify(&message, &sig, &[]); // Use the public to verify message signature
    /// assert!(v);
    /// # }
    /// # Ok(())}
    /// ```
    fn try_sign_with_seed(
        &self, seed: &[u8; 32], message: &[u8], ctx: &[u8],
    ) -> Result<Self::Signature, &'static str> {
        self.try_sign_with_rng(&mut DummyRng { data: seed }, message, ctx)
    }


    /// As [`Signer::try_sign`], for a message held in several parts, such as a header and a body
    /// in separate buffers. The parts are hashed in order and nothing is copied to join them. The
    /// result is the ordinary ML-DSA signature of the joined message, so [`Verifier::verify`]
    /// accepts it for the joined message. Where one part ends and the next begins is not signed:
    /// `[b"ab", b"c"]` and `[b"a", b"bc"]` are the same message, and an empty list is the empty
    /// message. This function utilizes the **OS default** random number generator.
    ///
    /// # Errors
    /// As [`Signer::try_sign`].
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(all(feature = "ml-dsa-65", feature = "default-rng"))] {
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, Signer, Verifier};
    ///
    /// let (header, body) = ([0u8, 1, 2], [3u8, 4, 5, 6, 7]);
    ///
    /// let keys = ml_dsa_65::KG::try_keygen(); // Generate both public and secret keys
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let sig = sk.try_multipart_sign(&[&header, &body], &[])?; // Sign the two parts in order
    /// assert!(pk.multipart_verify(&[&header, &body], &sig, &[]));
    /// assert!(pk.verify(&[0u8, 1, 2, 3, 4, 5, 6, 7], &sig, &[])); // The message in one piece
    /// # }
    /// # Ok(())}
    /// ```
    #[cfg(feature = "default-rng")]
    fn try_multipart_sign(
        &self, message: &[&[u8]], ctx: &[u8],
    ) -> Result<Self::Signature, &'static str> {
        self.try_multipart_sign_with_rng(&mut SystemRng, message, ctx)
    }


    /// As [`Signer::try_sign_with_rng`], for a message held in several parts; see
    /// [`Signer::try_multipart_sign`]. This function utilizes the **provided** random number
    /// generator.
    ///
    /// # Errors
    /// As [`Signer::try_sign_with_rng`].
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(feature = "ml-dsa-65")] {
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, Signer, Verifier};
    /// use rand_chacha::rand_core::SeedableRng;
    ///
    /// let (header, body) = ([0u8, 1, 2], [3u8, 4, 5, 6, 7]);
    /// let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(123);
    ///
    /// let keys = ml_dsa_65::KG::try_keygen_with_rng(&mut rng);
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let sig = sk.try_multipart_sign_with_rng(&mut rng, &[&header, &body], &[])?;
    /// assert!(pk.multipart_verify(&[&header, &body], &sig, &[]));
    /// # }
    /// # Ok(())}
    /// ```
    fn try_multipart_sign_with_rng(
        &self, rng: &mut impl CryptoRngCore, message: &[&[u8]], ctx: &[u8],
    ) -> Result<Self::Signature, &'static str>;


    /// As [`Signer::try_sign_with_seed`], for a message held in several parts; see
    /// [`Signer::try_multipart_sign`]. This function utilizes the **provided seed to support (less
    /// common) deterministic signatures**.
    ///
    /// # Errors
    /// As [`Signer::try_sign_with_seed`].
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(feature = "ml-dsa-65")] {
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, Signer, Verifier};
    ///
    /// let (header, body) = ([0u8, 1, 2], [3u8, 4, 5, 6, 7]);
    ///
    /// let (pk, sk) = &ml_dsa_65::KG::keygen_from_seed(&[1u8; 32]);
    /// let sig = sk.try_multipart_sign_with_seed(&[0u8; 32], &[&header, &body], &[])?;
    /// // The same bytes as signing the joined message with the same seed
    /// assert_eq!(sig, sk.try_sign_with_seed(&[0u8; 32], &[0u8, 1, 2, 3, 4, 5, 6, 7], &[])?);
    /// assert!(pk.multipart_verify(&[&header, &body], &sig, &[]));
    /// # }
    /// # Ok(())}
    /// ```
    fn try_multipart_sign_with_seed(
        &self, seed: &[u8; 32], message: &[&[u8]], ctx: &[u8],
    ) -> Result<Self::Signature, &'static str> {
        self.try_multipart_sign_with_rng(&mut DummyRng { data: seed }, message, ctx)
    }


    /// Attempt to sign a precomputed digest, returning a HashML-DSA signature on success, or an
    /// error if something went wrong. `hash` is `PH(M)` and `hash_oid` is the DER encoding of that
    /// pre-hash, including the tag and length. [`crate::pre_hash`] provides the NIST CSOR encodings,
    /// and for those `hash` must be the whole digest. This function does not hash `hash` again. It utilizes the **default OS** random number
    /// generator. Within one attempt, signing avoids source-level branches on secret data. The rejection loop
    /// in FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may repeat, so the number of attempts is
    /// not constant. The OS random number generator and `rho` (stored in the public key) are
    /// not treated as secret.
    ///
    /// # Errors
    /// Returns an error when the random number generator fails, the `ctx` is longer than 255 bytes,
    /// `hash_oid` does not have the tag and length of a DER-encoded OID (its content is not
    /// checked), `hash` is not the output length of a [`crate::pre_hash`] OID or is empty or longer
    /// than 1024 bytes, or signing exceeds its attempt limit; propagates internal errors.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(all(feature = "ml-dsa-65", feature = "default-rng"))] {
    /// use fips204::pre_hash;
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    /// use sha2::{Digest, Sha512};
    ///
    /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
    /// let digest = Sha512::digest(message); // The caller hashes the message
    ///
    /// // Generate key pair and signature
    /// let keys = ml_dsa_65::KG::try_keygen();  // Generate both public and secret keys
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let sig = sk.try_hash_sign(&digest, &[], &pre_hash::SHA2_512)?; // Use the secret key to sign the digest
    /// let v = pk.hash_verify(&digest, &sig, &[], &pre_hash::SHA2_512); // Use the public key to verify the digest signature
    /// assert!(v);
    /// # }
    /// # Ok(())}
    /// ```
    #[cfg(feature = "default-rng")]
    fn try_hash_sign(
        &self, hash: &[u8], ctx: &[u8], hash_oid: &[u8],
    ) -> Result<Self::Signature, &'static str> {
        self.try_hash_sign_with_rng(&mut SystemRng, hash, ctx, hash_oid)
    }


    /// Attempt to sign a precomputed digest, returning a HashML-DSA signature on success, or an
    /// error if something went wrong. `hash` is `PH(M)` and `hash_oid` is the DER encoding of that
    /// pre-hash, including the tag and length. [`crate::pre_hash`] provides the NIST CSOR encodings,
    /// and for those `hash` must be the whole digest. This function does not hash `hash` again. It utilizes the **provided** random number
    /// generator. Within one attempt, signing avoids source-level branches on secret data. The rejection loop
    /// in FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may repeat, so the number of attempts is
    /// not constant. The provided random number generator and `rho` (stored in the public key)
    /// are not treated as secret.
    ///
    /// # Errors
    /// Returns an error when the random number generator fails, the `ctx` is longer than 255 bytes,
    /// `hash_oid` does not have the tag and length of a DER-encoded OID (its content is not
    /// checked), `hash` is not the output length of a [`crate::pre_hash`] OID or is empty or longer
    /// than 1024 bytes, or signing exceeds its attempt limit; propagates internal errors.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(feature = "ml-dsa-65")] {
    /// use fips204::pre_hash;
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    /// use rand_chacha::rand_core::SeedableRng;
    /// use sha2::{Digest, Sha512};
    ///
    /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
    /// let digest = Sha512::digest(message); // The caller hashes the message
    /// let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(123);
    ///
    /// // Generate key pair and signature
    /// let keys = ml_dsa_65::KG::try_keygen_with_rng(&mut rng);  // Generate both public and secret keys
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let sig = sk.try_hash_sign_with_rng(&mut rng, &digest, &[], &pre_hash::SHA2_512)?;  // Use the secret key to sign the digest
    /// let v = pk.hash_verify(&digest, &sig, &[], &pre_hash::SHA2_512); // Use the public key to verify the digest signature
    /// assert!(v);
    /// # }
    /// # Ok(())}
    /// ```
    fn try_hash_sign_with_rng(
        &self, rng: &mut impl CryptoRngCore, hash: &[u8], ctx: &[u8], hash_oid: &[u8],
    ) -> Result<Self::Signature, &'static str>;


    /// Attempt to sign a precomputed digest, returning a HashML-DSA signature on success, or an
    /// error if something went wrong. `hash` is `PH(M)` and `hash_oid` is the DER encoding of that
    /// pre-hash, including the tag and length. [`crate::pre_hash`] provides the NIST CSOR encodings,
    /// and for those `hash` must be the whole digest. This function does not hash `hash` again. It utilizes the **provided seed to support (less
    /// common) deterministic signatures**. Within one attempt, signing avoids source-level branches
    /// on secret data. The rejection loop in FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may repeat, so
    /// the number of attempts is not constant. `rho`, stored in the public key, is not treated
    /// as secret. A fixed seed, such as all zeros, makes signing deterministic, which FIPS 204
    /// (section 3.4) advises against where side-channel or fault attacks are a concern.
    ///
    /// # Errors
    /// Returns an error when the `ctx` is longer than 255 bytes, `hash_oid` does not have the tag and
    /// length of a DER-encoded OID (its content is not checked), `hash` is not the output length of a
    /// [`crate::pre_hash`] OID or is empty or longer than 1024 bytes, or signing exceeds its attempt
    /// limit; propagates internal errors.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(feature = "ml-dsa-65")] {
    /// use fips204::pre_hash;
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    /// use rand_chacha::rand_core::SeedableRng;
    /// use sha2::{Digest, Sha512};
    ///
    /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
    /// let digest = Sha512::digest(message); // The caller hashes the message
    /// let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(123);
    ///
    /// // Generate key pair and signature
    /// let keys = ml_dsa_65::KG::try_keygen_with_rng(&mut rng);  // Generate both public and secret keys
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let sig = sk.try_hash_sign_with_seed(&[0u8;32], &digest, &[], &pre_hash::SHA2_512)?;  // Use the secret key to sign the digest
    /// let v = pk.hash_verify(&digest, &sig, &[], &pre_hash::SHA2_512); // Use the public key to verify the digest signature
    /// assert!(v);
    /// # }
    /// # Ok(())}
    /// ```
    fn try_hash_sign_with_seed(
        &self, seed: &[u8; 32], hash: &[u8], ctx: &[u8], hash_oid: &[u8],
    ) -> Result<Self::Signature, &'static str> {
        self.try_hash_sign_with_rng(&mut DummyRng { data: seed }, hash, ctx, hash_oid)
    }


    /// Retrieves the public key associated with this private/secret key
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(feature = "ml-dsa-65")] {
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, Signer};
    ///
    /// let (pk1, sk) = &ml_dsa_65::KG::keygen_from_seed(&[0u8; 32]);
    ///
    /// // The public key can be derived from the secret key
    /// let pk2 = sk.get_public_key();
    /// assert_eq!(*pk1, pk2);
    /// # }
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    fn get_public_key(&self) -> Self::PublicKey;
}

// This is for the deterministic signing functions
// It borrows the signing seed rnd, so that it adds no copy (FIPS 204 §3.6.3).
struct DummyRng<'a> {
    data: &'a [u8; 32],
}

impl RngCore for DummyRng<'_> {
    fn next_u32(&mut self) -> u32 { unimplemented!() }

    fn next_u64(&mut self) -> u64 { unimplemented!() }

    fn fill_bytes(&mut self, _out: &mut [u8]) { unimplemented!() }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        out.copy_from_slice(self.data);
        Ok(())
    }
}

impl CryptoRng for DummyRng<'_> {}

// This is for the functions that take neither a random generator nor a seed
#[cfg(feature = "default-rng")]
struct SystemRng;

#[cfg(feature = "default-rng")]
impl RngCore for SystemRng {
    fn next_u32(&mut self) -> u32 { unimplemented!() }

    fn next_u64(&mut self) -> u64 { unimplemented!() }

    fn fill_bytes(&mut self, _out: &mut [u8]) { unimplemented!() }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        OsRng.try_fill_bytes(out)?;
        // In a browser and in Node, `getrandom` passes the bytes through a JavaScript buffer of its
        // own, where they stay. Others overwrite them there; this crate never draws more than 32.
        if cfg!(all(target_family = "wasm", target_os = "unknown")) {
            OsRng.try_fill_bytes(&mut [0u8; 32])?;
        }
        Ok(())
    }
}

#[cfg(feature = "default-rng")]
impl CryptoRng for SystemRng {}


/// The Verifier trait is implemented for `PublicKey` on each of the security parameter sets.
///
/// `ctx` is the FIPS 204 context string, at most 255 bytes. Pass `&[]` unless your protocol defines
/// one. A signature verifies only with the `ctx` it was made with.
///
/// This trait is sealed: it cannot be implemented outside this crate.
pub trait Verifier: sealed::Sealed {
    /// The signature is specific to the chosen security parameter set, e.g., ml-dsa-44, ml-dsa-65
    /// or ml-dsa-87
    type Signature;

    /// Verifies a digital signature on a message with respect to a `PublicKey`. As this function
    /// operates on purely public data, it does not provide constant-time assurances. Returns `false`
    /// when `ctx` is longer than 255 bytes or the signature does not verify.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(all(feature = "ml-dsa-65", feature = "default-rng"))] {
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    ///
    /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
    ///
    /// // Generate key pair and signature
    /// let keys = ml_dsa_65::KG::try_keygen(); // Generate both public and secret keys
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let sig = sk.try_sign(&message, &[])?; // Use the secret key to generate a message signature
    /// let v = pk.verify(&message, &sig, &[]); // Use the public to verify message signature
    /// assert!(v);
    /// # }
    /// # Ok(())}
    /// ```
    #[must_use]
    fn verify(&self, message: &[u8], signature: &Self::Signature, ctx: &[u8]) -> bool {
        self.multipart_verify(&[message], signature, ctx)
    }


    /// As [`Verifier::verify`], for a message held in several parts. The parts are hashed in order
    /// and nothing is copied to join them. Where one part ends and the next begins is not signed,
    /// so this accepts any signature that [`Verifier::verify`] accepts for the joined message.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(feature = "ml-dsa-65")] {
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, Signer, Verifier};
    ///
    /// let (header, body) = ([0u8, 1, 2], [3u8, 4, 5, 6, 7]);
    ///
    /// let (pk, sk) = &ml_dsa_65::KG::keygen_from_seed(&[1u8; 32]);
    /// let sig = sk.try_sign_with_seed(&[0u8; 32], &[0u8, 1, 2, 3, 4, 5, 6, 7], &[])?;
    /// assert!(pk.multipart_verify(&[&header, &body], &sig, &[]));
    /// # }
    /// # Ok(())}
    /// ```
    #[must_use]
    fn multipart_verify(&self, message: &[&[u8]], signature: &Self::Signature, ctx: &[u8]) -> bool;


    /// Verifies a HashML-DSA signature over a precomputed digest. `hash` is `PH(M)` and `hash_oid`
    /// is the DER encoding of that pre-hash, including the tag and length; see [`crate::pre_hash`].
    /// The caller must supply the same digest and OID that were signed. As this function operates on
    /// purely public data, it does not provide constant-time assurances. Returns `false` when `ctx`
    /// is longer than 255 bytes, `hash_oid` does not have the tag and length of a DER-encoded OID (its
    /// content is not checked), `hash` is not the output length of a [`crate::pre_hash`] OID or is
    /// empty or longer than 1024 bytes, or the signature does not verify.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(all(feature = "ml-dsa-65", feature = "default-rng"))] {
    /// use fips204::pre_hash;
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    /// use sha2::{Digest, Sha512};
    ///
    /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
    /// let digest = Sha512::digest(message); // The caller hashes the message
    ///
    /// // Generate key pair and signature
    /// let keys = ml_dsa_65::KG::try_keygen();  // Generate both public and secret keys
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let sig = sk.try_hash_sign(&digest, &[], &pre_hash::SHA2_512)?; // Use the secret key to sign the digest
    /// let v = pk.hash_verify(&digest, &sig, &[], &pre_hash::SHA2_512); // Use the public key to verify the digest signature
    /// assert!(v);
    /// # }
    /// # Ok(())}
    /// ```
    #[must_use]
    fn hash_verify(
        &self, hash: &[u8], signature: &Self::Signature, ctx: &[u8], hash_oid: &[u8],
    ) -> bool;
}


/// The `SerDes` trait provides for validated serialization and deserialization of fixed- and correctly-size elements.
///
/// Note that FIPS 204 (section 3.6.2) specifies only exact length checks for the public key and signature, which the
/// fixed-size byte arrays enforce. Nonetheless, a `Result()` is returned during all deserialization operations to
/// preserve the ability to add future checks (and for symmetry across structures). Private key deserialization
/// also rejects a key whose `s1` or `s2` has a coefficient outside `[−η, η]`, which a malformed key can encode
/// (FIPS 204 section 7.2), and a key whose `t0` or `tr` does not match its `ρ`, `s1` and `s2`. A changed `K`
/// is not detected, because nothing else in the key depends on it.
///
/// Code that is generic over this trait reads the bytes with `to_bytes().as_ref()`, and loads a key
/// from a slice by converting it to the array reference first, `<&K::ByteArray>::try_from(slice)`,
/// which needs the bound `for<'a> &'a K::ByteArray: TryFrom<&'a [u8]>`.
///
/// This trait is sealed: it cannot be implemented outside this crate.
pub trait SerDes: sealed::Sealed {
    /// The encoded key as a fixed-size byte array: `[u8; SK_LEN]` for a private key and
    /// `[u8; PK_LEN]` for a public key, with the constants of the key's parameter-set module
    type ByteArray;

    /// What [`SerDes::to_bytes`] returns: `ByteArray` for a public key, and
    /// [`Zeroizing<ByteArray>`](crate::Zeroizing) for a private key, which dereferences to the
    /// array and wipes it when dropped. Either way `as_ref()` gives the bytes as a slice.
    type Bytes: AsRef<[u8]>;


    /// Produces a byte array of fixed-size specific to the struct being serialized. The key is not
    /// consumed. The bytes of a private key come wrapped in [`Zeroizing`](crate::Zeroizing), which
    /// wipes them when dropped; a copy taken out of the wrapper is the caller's to wipe. Use the
    /// wrapper where it is returned: moving it, for example into `Ok(..)`, `Some(..)` or a `Box`,
    /// can leave a copy of the bytes behind that nothing wipes. Do not print it with `{:?}`: with
    /// `zeroize` 1.9.0 or older that shows the bytes.
    ///
    /// Encoding undoes the cached transform. Encode a key once when the bytes are
    /// needed, and verify from the `PublicKey` rather than serializing it on each verify.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(all(feature = "ml-dsa-65", feature = "default-rng"))] {
    /// use fips204::ml_dsa_65; // Could also be ml_dsa_44 or ml_dsa_87.
    /// use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    ///
    /// let message = [0u8, 1, 2, 3, 4, 5, 6, 7];
    ///
    /// // Generate key pair and signature
    /// let keys = ml_dsa_65::KG::try_keygen(); // Generate both public and secret keys
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let pk_bytes = pk.to_bytes(); // Serialize the public key
    /// let sk_bytes = sk.to_bytes(); // Serialize the private key
    /// # }
    /// # Ok(())}
    /// ```
    #[must_use]
    fn to_bytes(&self) -> Self::Bytes;


    /// Reads a byte array of fixed-size specific to the struct being deserialized; performs
    /// validation. The array is taken by reference, so the call does not copy it. A slice converts
    /// with `<&[u8; SK_LEN]>::try_from(slice)`, which fails on a wrong length.
    ///
    /// For a public key only the length is checked, so any bytes load. For some, such as all zeros,
    /// anyone can make signatures that verify: take public keys only from an authenticated source.
    ///
    /// Borrow a private key from the result, as in the example. Moving it out can leave a copy.
    ///
    /// # Errors
    /// Returns an error on malformed input.
    ///
    /// # Examples
    /// ```rust
    /// # use std::error::Error;
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// # #[cfg(all(feature = "ml-dsa-87", feature = "default-rng"))] {
    /// use fips204::ml_dsa_87; // Could also be ml_dsa_44 or ml_dsa_65.
    /// use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    ///
    /// // Generate key pair and signature
    /// let keys = ml_dsa_87::try_keygen(); // Generate both public and secret keys
    /// let (pk, sk) = keys.as_ref().map_err(|e| *e)?;
    /// let pk_bytes = pk.to_bytes(); // Serialize the public key
    /// let sk_bytes = sk.to_bytes(); // Serialize the private key
    /// let pk2 = ml_dsa_87::PublicKey::try_from_bytes(&pk_bytes)?;
    /// let loaded = ml_dsa_87::PrivateKey::try_from_bytes(&sk_bytes);
    /// let sk2 = loaded.as_ref().map_err(|e| *e)?;
    /// assert_eq!(*pk, pk2);
    /// # }
    /// # Ok(())}
    /// ```
    fn try_from_bytes(ba: &Self::ByteArray) -> Result<Self, &'static str>
    where
        Self: Sized;
}
