use zeroize::{Zeroize, ZeroizeOnDrop};


/// DER-encoded OIDs for commonly used digest functions for the pre-hash variant of ML-DSA.
/// See RFC 6234 (for SHA2), RFC 9688 (for SHA3), and RFC 8702 (for SHAKE).
/// These are all within the OID space prefixed by 2.16.840.1.101.3.4.2, a.k.a.
/// joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101) csor(3) nistalgorithm(4) hashalgs(2)
/// See also <https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration#Hash>
///
/// The caller hashes the message. With one of these OIDs, `try_hash_sign` and `hash_verify` need
/// the whole digest: 28 bytes for the -224 functions, 32 for the -256 functions and SHAKE128
/// (256-bit output), 48 for the -384 functions, and 64 for the -512 functions and SHAKE256
/// (512-bit output). Another OID must be DER-encoded (only its tag and length are checked) and
/// takes a digest of 1 to 1024 bytes.
///
/// To keep the strength of the parameter set (FIPS 204 §5.4), use a digest of at least 32 bytes
/// for ML-DSA-44, 48 for ML-DSA-65 and 64 for ML-DSA-87. For any other OID, the hash function
/// itself also needs 128, 192 or 256 bits of strength against collisions and second preimages,
/// and FIPS 204 wants an approved hash function or XOF. The library does not check the strength.
pub mod pre_hash {
    /// DER-encoded OID for id-sha224
    pub const SHA2_224: [u8; 11] =
        [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04];
    /// DER-encoded OID for id-sha256
    pub const SHA2_256: [u8; 11] =
        [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    /// DER-encoded OID for id-sha384
    pub const SHA2_384: [u8; 11] =
        [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
    /// DER-encoded OID for id-sha512
    pub const SHA2_512: [u8; 11] =
        [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
    /// DER-encoded OID for id-sha512-224
    pub const SHA2_512_224: [u8; 11] =
        [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x05];
    /// DER-encoded OID for id-sha512-256
    pub const SHA2_512_256: [u8; 11] =
        [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x06];
    /// DER-encoded OID for id-sha3-224
    pub const SHA3_224: [u8; 11] =
        [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x07];
    /// DER-encoded OID for id-sha3-256
    pub const SHA3_256: [u8; 11] =
        [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08];
    /// DER-encoded OID for id-sha3-384
    pub const SHA3_384: [u8; 11] =
        [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09];
    /// DER-encoded OID for id-sha3-512
    pub const SHA3_512: [u8; 11] =
        [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0A];
    /// DER-encoded OID for id-shake128
    pub const SHAKE_128: [u8; 11] =
        [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0B];
    /// DER-encoded OID for id-shake256
    pub const SHAKE_256: [u8; 11] =
        [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0C];

    /// The digest length in bytes for each OID above. SHAKE128 outputs 256 bits, as in FIPS 204
    /// Algorithm 4 (line 19), and SHAKE256, which is not among its cases, 512 bits.
    const DIGEST_LENS: [(&[u8], usize); 12] = [
        (&SHA2_224, 28),
        (&SHA2_256, 32),
        (&SHA2_384, 48),
        (&SHA2_512, 64),
        (&SHA2_512_224, 28),
        (&SHA2_512_256, 32),
        (&SHA3_224, 28),
        (&SHA3_256, 32),
        (&SHA3_384, 48),
        (&SHA3_512, 64),
        (&SHAKE_128, 32),
        (&SHAKE_256, 64),
    ];

    /// The digest length in bytes for an OID in this module, or `None` for any other OID.
    pub(crate) fn digest_len(oid: &[u8]) -> Option<usize> {
        // Form required by formal verification: `find_map()`, not `find().map()`
        DIGEST_LENS.iter().find_map(|&(known, len)| (known == oid).then_some(len))
    }
}


/// Private key specific to the target security parameter set that contains
/// precomputed elements which improve signature performance.
///
/// Implements the [`crate::traits::Signer`] and [`crate::traits::SerDes`] traits.
#[derive(Zeroize)]
#[repr(align(8))]
pub struct PrivateKey<const K: usize, const L: usize> {
    pub(crate) rho: [u8; 32],
    pub(crate) cap_k: [u8; 32],
    pub(crate) tr: [u8; 64],
    pub(crate) s_1_hat: [T; L],
    pub(crate) s_2_hat: [T; K],
    pub(crate) t_0_hat: [T; K],
}


impl<const K: usize, const L: usize> PrivateKey<K, L> {
    /// For `Clone`, which also wipes the stack that this uses
    pub(crate) fn copy(&self) -> Self {
        PrivateKey {
            rho: self.rho,
            cap_k: self.cap_k,
            tr: self.tr,
            s_1_hat: self.s_1_hat.clone(),
            s_2_hat: self.s_2_hat.clone(),
            t_0_hat: self.t_0_hat.clone(),
        }
    }
}


// The registers too: a copy of the key or of its bytes goes through them
impl<const K: usize, const L: usize> Drop for PrivateKey<K, L> {
    fn drop(&mut self) {
        self.zeroize();
        crate::helpers::wipe_registers();
    }
}

impl<const K: usize, const L: usize> ZeroizeOnDrop for PrivateKey<K, L> {}


/// Public key specific to the target security parameter set that contains
/// precomputed elements which improve verification performance.
///
/// Implements the [`crate::traits::Verifier`] and [`crate::traits::SerDes`] traits.
///
/// Two public keys are equal exactly when their encodings are equal.
#[derive(Clone)]
#[repr(align(8))]
pub struct PublicKey<const K: usize, const L: usize> {
    pub(crate) rho: [u8; 32],
    pub(crate) tr: [u8; 64],
    pub(crate) t1_d2_hat: [T; K],
}


// Shows the name and the public seed ρ, not the cached polynomials (1,024 to 2,048 numbers).
impl<const K: usize, const L: usize> core::fmt::Debug for PublicKey<K, L> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKey").field("rho", &self.rho).finish_non_exhaustive()
    }
}


// Written by hand, so that `T`, which also holds the secret polynomials of a private key, gets
// no `==`. Everything compared here is public.
impl<const K: usize, const L: usize> PartialEq for PublicKey<K, L> {
    fn eq(&self, other: &Self) -> bool {
        self.rho == other.rho
            && self.tr == other.tr
            && self.t1_d2_hat.iter().zip(&other.t1_d2_hat).all(|(a, b)| a.0 == b.0)
    }
}


impl<const K: usize, const L: usize> Eq for PublicKey<K, L> {}


/// Polynomial coefficients in R, with default R0
#[derive(Clone, Zeroize, ZeroizeOnDrop)] // no `Debug` or `==`: many hold secrets
#[repr(align(8))]
pub(crate) struct R(pub(crate) [i32; 256]);
pub(crate) const R0: R = R([0i32; 256]);


/// The NTT of a polynomial, an element of `T_q` (FIPS 204 §2.5), with default T0
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
#[repr(align(8))]
pub(crate) struct T(pub(crate) [i32; 256]);
pub(crate) const T0: T = T([0i32; 256]);


/// Individual Zq element
pub(crate) type Zq = i32;
