// Signing and verifying a message held in parts gives the same result as the joined message, for
// every way of cutting it. Keys round-trip through their bytes, and public keys compare and print.
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use rand_chacha::rand_core::SeedableRng;

// Code generic over `SerDes`: the bytes out as a slice, and back in through the array reference.
fn reload<K: SerDes>(key: &K) -> K
where
    for<'a> &'a K::ByteArray: TryFrom<&'a [u8]>,
{
    let bytes = key.to_bytes();
    let Ok(array) = <&K::ByteArray>::try_from(bytes.as_ref()) else { panic!("wrong length") };
    K::try_from_bytes(array).unwrap()
}

macro_rules! multipart_test {
    ($name:ident, $keys:ident, $feature:literal, $set:ident) => {
        #[test]
        #[cfg(feature = $feature)]
        fn $name() {
            use fips204::$set;
            let (pk, sk) = $set::KG::keygen_from_seed(&[5u8; 32]);
            let (seed, ctx) = ([6u8; 32], [7u8; 3]);
            let msg: [u8; 9] = core::array::from_fn(|i| i as u8);
            let joined = sk.try_sign_with_seed(&seed, &msg, &ctx).unwrap();
            assert!(pk.verify(&msg, &joined, &ctx));

            // Bit i of `cuts` puts a boundary after byte i: 256 ways, from one part to nine.
            for cuts in 0u32..256 {
                let (mut parts, mut start): (Vec<&[u8]>, usize) = (Vec::new(), 0);
                for i in 0..8 {
                    if cuts >> i & 1 == 1 {
                        parts.push(&msg[start..=i]);
                        start = i + 1;
                    }
                }
                parts.push(&msg[start..]);
                let sig = sk.try_multipart_sign_with_seed(&seed, &parts, &ctx).unwrap();
                assert!(sig == joined, "cuts {cuts:#b}");
                assert!(pk.multipart_verify(&parts, &joined, &ctx), "cuts {cuts:#b}");
            }

            // Empty parts add nothing, and no parts at all is the empty message.
            let with_empty: [&[u8]; 5] = [&[], &msg[..4], &[], &msg[4..], &[]];
            assert!(sk.try_multipart_sign_with_seed(&seed, &with_empty, &ctx).unwrap() == joined);
            assert!(pk.multipart_verify(&with_empty, &joined, &ctx));
            let empty = sk.try_sign_with_seed(&seed, &[], &ctx).unwrap();
            assert!(sk.try_multipart_sign_with_seed(&seed, &[], &ctx).unwrap() == empty);
            assert!(pk.multipart_verify(&[], &empty, &ctx));
            assert!(pk.multipart_verify(&[&[], &[]], &empty, &ctx));
            assert!(!pk.multipart_verify(&[], &joined, &ctx));

            // A different message, a different order, or a different context does not verify.
            assert!(!pk.multipart_verify(&[&msg[..4], &msg[5..]], &joined, &ctx));
            assert!(!pk.multipart_verify(&[&msg[4..], &msg[..4]], &joined, &ctx));
            assert!(!pk.multipart_verify(&[&msg[..4], &msg[4..]], &joined, &[]));
            // The context limit is the same as for a single message.
            assert!(sk.try_multipart_sign_with_seed(&seed, &[&msg], &[0u8; 256]).is_err());
            // The hook signs the M′ that a 256-byte context would give (its length byte wraps to 0),
            // so only the length check rejects this signature.
            #[cfg(feature = "acvp-internal")]
            #[allow(deprecated)]
            {
                let long = [0u8; 256];
                let m_prime = [&[0u8, 0][..], &long, &msg].concat();
                let mut rng = rand_chacha::ChaCha8Rng::from_seed([8u8; 32]);
                let sig = sk.sign_internal(&mut rng, &m_prime, false).unwrap();
                assert!(sk.sign_internal(&mut rng, &m_prime, false).unwrap() == sig); // rng is not used
                assert!(pk.verify_internal(&m_prime, &sig));
                assert!(!pk.multipart_verify(&[&msg], &sig, &long));
            }

            // With a generator, and with the OS generator when it is built in.
            let mut rng = rand_chacha::ChaCha8Rng::from_seed([8u8; 32]);
            let sig =
                sk.try_multipart_sign_with_rng(&mut rng, &[&msg[..1], &msg[1..]], &ctx).unwrap();
            assert!(pk.verify(&msg, &sig, &ctx));
            #[cfg(feature = "default-rng")]
            {
                let sig = sk.try_multipart_sign(&[&msg[..8], &msg[8..]], &ctx).unwrap();
                assert!(pk.verify(&msg, &sig, &ctx));
                assert!(sk.try_multipart_sign(&[&msg], &ctx).unwrap() != sig); // rnd is fresh
            }
        }

        #[test]
        #[cfg(feature = $feature)]
        fn $keys() {
            use fips204::$set;
            let (pk, sk) = $set::KG::keygen_from_seed(&[5u8; 32]);

            // Serialization does not consume the key, and the bytes load as the same key.
            let (pk_bytes, sk_bytes) = (pk.to_bytes(), sk.to_bytes());
            let sk2 = reload(&sk);
            assert!(*sk2.to_bytes() == *sk_bytes);
            let sign =
                |sk: &$set::PrivateKey| sk.try_sign_with_seed(&[6u8; 32], b"m", &[]).unwrap();
            assert!(sign(&sk2) == sign(&sk));

            // Public keys compare equal however they were made, and differ for different keys.
            assert!(pk == reload(&pk));
            assert!(pk == sk.get_public_key());
            assert!(pk == pk.clone());
            let (other, mut other_sk) = $set::KG::keygen_from_seed(&[9u8; 32]);
            assert!(pk != other);
            other_sk.clone_from(&sk);
            assert!(*other_sk.to_bytes() == *sk_bytes);
            // The OS generator gives a fresh key and a fresh signature each time.
            #[cfg(feature = "default-rng")]
            {
                assert!($set::try_keygen().unwrap().0 != $set::try_keygen().unwrap().0);
                let oid = &fips204::pre_hash::SHA2_256;
                assert!(sk.try_sign(b"m", &[]).unwrap() != sk.try_sign(b"m", &[]).unwrap());
                let hash_sign = || sk.try_hash_sign(&[7u8; 32], &[], oid).unwrap();
                assert!(hash_sign() != hash_sign());
            }
            // One bit changed in ρ, or in t1, makes a different key
            for at in [0, 31, 32, pk_bytes.len() - 1] {
                let mut bytes = pk_bytes;
                bytes[at] ^= 1;
                assert!($set::PublicKey::try_from_bytes(&bytes).unwrap() != pk, "byte {at}");
            }
            // `Debug` shows the name and ρ, not the cached polynomials.
            let shown = format!("{pk:?}");
            assert!(shown.starts_with("PublicKey { rho: [") && shown.len() < 300);
        }
    };
}

multipart_test!(multipart_44, keys_44, "ml-dsa-44", ml_dsa_44);
multipart_test!(multipart_65, keys_65, "ml-dsa-65", ml_dsa_65);
multipart_test!(multipart_87, keys_87, "ml-dsa-87", ml_dsa_87);
