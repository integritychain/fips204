#![no_main]
use fips204::ml_dsa_44::{PrivateKey, PublicKey, KG, SIG_LEN};
use fips204::pre_hash;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use libfuzzer_sys::fuzz_target;
use rand_core::OsRng;

fuzz_target!(|data: [u8; 2560 + 2420 + 1312]| {
    // sk_len + sig_len + pk_len = 6292

    // A good reference set
    let (pk_good, sk_good) = KG::try_keygen().unwrap();
    let sig_good = sk_good.try_sign(&[0u8, 1, 2, 3], &[]).unwrap();

    let sig_bad = core::array::from_fn(|i| sig_good[i] ^ data[i]);
    let _ = pk_good.verify(&[0u8, 1, 2, 3], &sig_bad, &[]); // Any result is fine; the fuzzer looks for panics

    // Deserialize a 'fuzzy' secret key. Its parts almost never agree, so the 'fuzzy' key used below
    // is generated from a 'fuzzy' seed instead
    let sk_bytes: &[u8; 2560] = data[0..2560].try_into().unwrap();
    let _ = PrivateKey::try_from_bytes(sk_bytes);
    let (_, sk_fuzz) = KG::keygen_from_seed(data[0..32].try_into().unwrap());

    // Extract a 'fuzzy' signature
    let sig_fuzz: [u8; SIG_LEN] = data[2560..2560 + 2420].try_into().unwrap();

    // Extract then deserialize a 'fuzzy' public key
    let pk_bytes: &[u8; 1312] = data[2560 + 2420..2560 + 2420 + 1312].try_into().unwrap();
    let pk_fuzz = PublicKey::try_from_bytes(pk_bytes);

    // Try to use 'fuzzy' sk
    let sig1 = sk_fuzz.try_sign(&[0u8, 1, 2, 3], &[]).unwrap();
    // ...with good pk
    let _res = pk_good.verify(&[0u8, 1, 2, 3], &sig1, &[]);

    // Try to use 'fuzzy' pk
    if let Ok(ref pk) = pk_fuzz {
        let _res = pk.verify(&[0u8, 1, 2, 3], &sig_fuzz, &[]);
    }

    // Try to use 'fuzzy' sk and 'fuzzy' pk
    if let Ok(pk) = pk_fuzz {
        // The digest has the length of the OID's hash function
        let (oid, len) = [
            (&pre_hash::SHA2_256[..], 32),
            (&pre_hash::SHA2_512[..], 64),
            (&pre_hash::SHAKE_128[..], 32),
        ][usize::from(data[0]) % 3];
        let digest = [0u8; 64];
        let sig = sk_fuzz.try_hash_sign_with_rng(&mut OsRng, &digest[..len], &[], oid).unwrap();
        let _res = pk.hash_verify(&digest[..len], &sig, &[], oid);
    }
});
