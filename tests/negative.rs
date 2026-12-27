// Negative tests for input checking.
#[cfg(feature = "ml-dsa-44")]
use fips204::ml_dsa_44;
#[cfg(feature = "ml-dsa-65")]
use fips204::ml_dsa_65;
#[cfg(feature = "ml-dsa-87")]
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};


// Sets coefficient j of polynomial `poly` of s1 || s2 in a serialized private key. skEncode stores
// each coefficient x as η − x in c = bitlen(2η) bits, low bits first, after ρ || K || tr.
#[allow(dead_code)]
fn set_s(sk: &mut [u8], c: usize, poly: usize, j: usize, field: u8) {
    let bit0 = 8 * 128 + (256 * poly + j) * c;
    for k in 0..c {
        let (byte, bit) = ((bit0 + k) / 8, (bit0 + k) % 8);
        sk[byte] = (sk[byte] & !(1 << bit)) | (((field >> k) & 1) << bit);
    }
}


// PrivateKey::try_from_bytes rejects an s1 or s2 coefficient outside [−η, η], which FIPS 204 §7.2
// notes a malformed key can encode. Each set checks the first s1 coefficient and the last s2
// coefficient.
macro_rules! s_range_test {
    ($name:ident, $feature:literal, $set:ident, $eta:expr, $l:expr, $k:expr) => {
        #[test]
        #[cfg(feature = $feature)]
        fn $name() {
            let c = if $eta == 2 { 3 } else { 4 };
            let (pk, sk) = $set::KG::keygen_from_seed(&[1u8; 32]);
            let sk_bytes = *sk.to_bytes();
            let msg = [2u8; 8];

            let sk = $set::PrivateKey::try_from_bytes(&sk_bytes).unwrap();
            let sig = sk.try_sign_with_seed(&[3u8; 32], &msg, &[]).unwrap();
            assert!(pk.verify(&msg, &sig, &[]));

            for (poly, j) in [(0, 0), ($l + $k - 1, 255)] {
                // 2η + 1 and the largest stored value decode below −η.
                for field in [2 * $eta + 1, (1 << c) - 1] {
                    let mut bytes = sk_bytes;
                    set_s(&mut bytes, c, poly, j, field);
                    let res = $set::PrivateKey::try_from_bytes(&bytes);
                    assert_eq!(res.err(), Some("Alg 25: s1 or s2 out of range"));
                }
            }

            // Two coefficients below −η do not cancel each other out.
            let mut bytes = sk_bytes;
            set_s(&mut bytes, c, 0, 0, 2 * $eta + 1);
            set_s(&mut bytes, c, $l + $k - 1, 255, 2 * $eta + 1);
            let res = $set::PrivateKey::try_from_bytes(&bytes);
            assert_eq!(res.err(), Some("Alg 25: s1 or s2 out of range"));
        }
    };
}

s_range_test!(s_range_44, "ml-dsa-44", ml_dsa_44, 2, 4, 4);
s_range_test!(s_range_65, "ml-dsa-65", ml_dsa_65, 4, 5, 6);
s_range_test!(s_range_87, "ml-dsa-87", ml_dsa_87, 2, 7, 8);


// PrivateKey::try_from_bytes rejects a key whose parts do not agree: it recomputes t = A·s1 + s2
// and compares t0 and tr with the stored ones. K cannot be checked: nothing else depends on it.
macro_rules! consistency_test {
    ($name:ident, $feature:literal, $set:ident, $k:expr, $seed:expr) => {
        #[test]
        #[cfg(feature = $feature)]
        fn $name() {
            // A rare seed: a coefficient of A·s1 + s2 is below 0 before its reduction
            let mut seed = [0u8; 32];
            seed[..4].copy_from_slice(&u32::to_le_bytes($seed));
            let (pk, sk) = $set::KG::keygen_from_seed(&seed);
            let sk_bytes = *sk.to_bytes();
            let loaded = $set::PrivateKey::try_from_bytes(&sk_bytes).unwrap();
            assert_eq!(loaded.get_public_key(), pk);

            // One bit changed in ρ, and in the first and the last byte of tr
            for (at, error) in [
                (0, "Alg 25: t0 does not match s1 and s2"),
                (64, "Alg 25: tr does not match the public key"),
                (127, "Alg 25: tr does not match the public key"),
            ] {
                let mut bytes = sk_bytes;
                bytes[at] ^= 1;
                let res = $set::PrivateKey::try_from_bytes(&bytes);
                assert_eq!(res.err(), Some(error), "byte {at}");
            }
            // One bit changed in each byte of t0, so in every coefficient (each has 13 bits)
            for at in sk_bytes.len() - 416 * $k..sk_bytes.len() {
                let mut bytes = sk_bytes;
                bytes[at] ^= 1;
                let res = $set::PrivateKey::try_from_bytes(&bytes);
                assert_eq!(res.err(), Some("Alg 25: t0 does not match s1 and s2"), "byte {at}");
            }
            // Two rows of t0 exchanged: every difference occurs twice, and they must not cancel
            let mut bytes = sk_bytes;
            bytes[sk_bytes.len() - 832..].rotate_left(416);
            let res = $set::PrivateKey::try_from_bytes(&bytes);
            assert_eq!(res.err(), Some("Alg 25: t0 does not match s1 and s2"));
            // One bit changed in K: the key loads, and its signatures verify
            let mut bytes = sk_bytes;
            bytes[32] ^= 1;
            let altered = $set::PrivateKey::try_from_bytes(&bytes).unwrap();
            let sig = altered.try_sign_with_seed(&[5u8; 32], b"m", &[]).unwrap();
            assert!(pk.verify(b"m", &sig, &[]));
            assert_eq!(altered.get_public_key(), pk);
        }
    };
}

consistency_test!(consistency_44, "ml-dsa-44", ml_dsa_44, 4, 10102);
consistency_test!(consistency_65, "ml-dsa-65", ml_dsa_65, 6, 9513);
consistency_test!(consistency_87, "ml-dsa-87", ml_dsa_87, 8, 15273);


// HashML-DSA takes the digest, not the message. For a `pre_hash` OID the digest must have that
// function's output length, so a message passed in its place is an error rather than a signature
// no other implementation verifies. Other OIDs must be DER-encoded, which fixes where the OID ends
// and the digest begins in M′.
#[test]
#[cfg(feature = "ml-dsa-44")]
fn hash_sign_digest_and_oid_checks_44() {
    use fips204::pre_hash;
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&[1u8; 32]);
    let seed = [3u8; 32];
    let ctx = b"ctx";

    for (oid, len) in [
        (&pre_hash::SHA2_224[..], 28),
        (&pre_hash::SHA2_256, 32),
        (&pre_hash::SHA2_384, 48),
        (&pre_hash::SHA2_512, 64),
        (&pre_hash::SHA2_512_224, 28),
        (&pre_hash::SHA2_512_256, 32),
        (&pre_hash::SHA3_224, 28),
        (&pre_hash::SHA3_256, 32),
        (&pre_hash::SHA3_384, 48),
        (&pre_hash::SHA3_512, 64),
        (&pre_hash::SHAKE_128, 32),
        (&pre_hash::SHAKE_256, 64),
    ] {
        let digest = [7u8; 65];
        let sig = sk.try_hash_sign_with_seed(&seed, &digest[..len], ctx, oid).unwrap();
        assert!(pk.hash_verify(&digest[..len], &sig, ctx, oid));
        for bad_len in [0, len - 1, len + 1] {
            assert_eq!(
                sk.try_hash_sign_with_seed(&seed, &digest[..bad_len], ctx, oid).err(),
                Some("HashML-DSA.Sign: digest length does not match the OID")
            );
            assert!(!pk.hash_verify(&digest[..bad_len], &sig, ctx, oid));
        }
    }

    // OIDs that are empty or not DER
    let digest = [7u8; 32];
    let sig = sk.try_hash_sign_with_seed(&seed, &digest, ctx, &pre_hash::SHA2_256).unwrap();
    assert_eq!(
        sk.try_hash_sign_with_seed(&seed, &digest, ctx, &[]).err(),
        Some("HashML-DSA.Sign: OID is empty")
    );
    for oid in
        [&[0xffu8][..], &[0x06], &[0x06, 0x00], &[0x04, 0x01, 0x00], &pre_hash::SHA2_256[..10]]
    {
        assert_eq!(
            sk.try_hash_sign_with_seed(&seed, &digest, ctx, oid).err(),
            Some("HashML-DSA.Sign: OID is not DER encoded")
        );
        assert!(!pk.hash_verify(&digest, &sig, ctx, oid));
    }

    // The same bytes of OID || digest, split elsewhere, do not verify
    let mut shifted = vec![pre_hash::SHA2_256[10]];
    shifted.extend_from_slice(&digest);
    assert!(!pk.hash_verify(&shifted, &sig, ctx, &pre_hash::SHA2_256[..10]));
    let whole = [&pre_hash::SHA2_256[..], &digest].concat();
    assert!(!pk.hash_verify(&whole, &sig, ctx, &[]));

    // The length of an OID is one byte, 1 to 127. The long form, from 128 on, is not accepted.
    for (len, ok) in [(1u8, true), (127, true), (128, false)] {
        let mut oid = vec![0x06, len];
        oid.resize(2 + usize::from(len), 0x2a);
        assert_eq!(sk.try_hash_sign_with_seed(&seed, &digest, ctx, &oid).is_ok(), ok, "{len}");
    }

    // Another DER OID (here 1.2.3.4) takes a digest of 1 to 1024 bytes, which is signed
    let other_oid = [0x06, 0x03, 0x2a, 0x03, 0x04];
    for len in [1, 20, 1024] {
        let digest = vec![9u8; len];
        let sig = sk.try_hash_sign_with_seed(&seed, &digest, ctx, &other_oid).unwrap();
        assert!(pk.hash_verify(&digest, &sig, ctx, &other_oid));
        assert!(!pk.hash_verify(&[&digest[..len - 1], &[8]].concat(), &sig, ctx, &other_oid));
    }
    assert!(sk.try_hash_sign_with_seed(&seed, &[9u8; 1025], ctx, &other_oid).is_err());

    // An empty digest is rejected, on signing and on verification
    assert_eq!(
        sk.try_hash_sign_with_seed(&seed, &[], ctx, &other_oid).err(),
        Some("HashML-DSA.Sign: digest is empty")
    );
    // The hook signs the 𝑀′ of a digest with a wrong length, so only the check stops the signature
    #[cfg(feature = "acvp-internal")]
    #[allow(deprecated)]
    for (oid, len) in [
        (&other_oid[..], 0),
        (&other_oid, 1025),
        (&pre_hash::SHA2_256, 31),
        (&pre_hash::SHA2_256, 33),
    ] {
        use rand_chacha::rand_core::SeedableRng;
        let digest = vec![9u8; len];
        let m_prime = [&[1u8, 3][..], ctx, oid, &digest].concat();
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(1);
        let sig = sk.sign_internal(&mut rng, &m_prime, false).unwrap();
        assert!(sk.sign_internal(&mut rng, &m_prime, false).unwrap() == sig); // rng is not used
        assert!(pk.verify_internal(&m_prime, &sig));
        assert!(!pk.hash_verify(&digest, &sig, ctx, oid), "{len}");
    }
}


// Signing and verifying refuse a context over 255 bytes. Cutting it instead, to 255 bytes or to its
// length mod 256 (none here), would accept a signature made for the shorter context.
#[test]
#[cfg(feature = "ml-dsa-44")]
fn context_limit_44() {
    use fips204::pre_hash::SHA2_256;
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&[1u8; 32]);
    let (seed, msg, digest, mut ctx) = ([3u8; 32], b"message", [7u8; 32], [5u8; 256]);
    ctx[..3].copy_from_slice(&[6, 1, 5]); // a DER-encoded OID, for the last signature
    assert_eq!(sk.try_sign_with_seed(&seed, msg, &ctx).err(), Some("ML-DSA.Sign: ctx too long"));
    assert_eq!(
        sk.try_hash_sign_with_seed(&seed, &digest, &ctx, &SHA2_256).err(),
        Some("HashML-DSA.Sign: ctx too long")
    );
    for cut in [0, 255] {
        let sig = sk.try_sign_with_seed(&seed, msg, &ctx[..cut]).unwrap();
        assert!(pk.verify(msg, &sig, &ctx[..cut]));
        assert!(!pk.verify(msg, &sig, &ctx), "{cut}");
        let sig = sk.try_hash_sign_with_seed(&seed, &digest, &ctx[..cut], &SHA2_256).unwrap();
        assert!(pk.hash_verify(&digest, &sig, &ctx[..cut], &SHA2_256));
        assert!(!pk.hash_verify(&digest, &sig, &ctx, &SHA2_256), "{cut}");
    }
    // 𝑀′ has one byte for the length, and 256 would be stored as 0. So the bytes of the context, put
    // at the start of the message, or in the OID and the start of the digest, give the same 𝑀′
    // without a context: only the check stops these.
    let joined = [&ctx[..], msg].concat();
    let sig = sk.try_sign_with_seed(&seed, &joined, &[]).unwrap();
    assert!(!pk.verify(msg, &sig, &ctx));
    let joined = [&ctx[3..], &SHA2_256, &digest].concat();
    let sig = sk.try_hash_sign_with_seed(&seed, &joined, &[], &ctx[..3]).unwrap();
    assert!(!pk.hash_verify(&digest, &sig, &ctx, &SHA2_256));
}


// This stops compiling if a private key no longer implements `ZeroizeOnDrop`.
#[test]
#[cfg(feature = "ml-dsa-44")]
fn private_key_wipes_on_drop_44() {
    fn check<T: zeroize::ZeroizeOnDrop>() {}
    check::<ml_dsa_44::PrivateKey>();
}
