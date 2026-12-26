// The README says how much stack a call needs. Here each call runs on a thread with just that much;
// an overflow ends the test program. Not on Windows, where Rust sets part of a thread's stack aside
// for reporting an overflow. The address sanitizer makes every call use more: skip this test then.
#![cfg(unix)]

use fips204::pre_hash::SHA2_256;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use std::{hint::black_box, thread};

/// Whether the compiler puts two arrays that are never in use together in the same place
fn optimized() -> bool {
    let first = {
        let array = [1u8; 64];
        black_box(&array).as_ptr() as usize
    };
    let array = [2u8; 64]; // not the same contents: the compiler would keep the first one
    first == black_box(&array).as_ptr() as usize
}

fn on_stack(kib: usize, f: impl FnOnce() -> bool + Send) {
    // An unoptimized build needs up to twice as much. The dev profile of this crate is optimized, so
    // CI also runs this test with `CARGO_PROFILE_DEV_OPT_LEVEL=0`.
    let kib = if optimized() { kib } else { 2 * kib };
    thread::scope(|s| {
        let thread = thread::Builder::new().stack_size(kib * 1024).spawn_scoped(s, f);
        assert!(thread.unwrap().join().unwrap());
    });
}

macro_rules! check_set {
    ($set:ident, $kib:literal) => {
        use fips204::$set::{PrivateKey, PublicKey, KG};
        let (seed, msg, ctx, oid) = (&[1u8; 32], &[2u8; 32], &[3u8; 3], &SHA2_256);
        let rng = &mut ChaCha8Rng::seed_from_u64(4);
        let (pk, sk) = &KG::keygen_from_seed(seed);
        let (pk_bytes, sk_bytes) = (&pk.to_bytes(), &sk.to_bytes());
        let sig = &sk.try_sign_with_seed(seed, msg, ctx).unwrap();
        let hash_sig = &sk.try_hash_sign_with_seed(seed, msg, ctx, oid).unwrap();

        on_stack($kib, || black_box(&KG::keygen_from_seed(seed)).0 == *pk);
        on_stack($kib, || black_box(&KG::try_keygen_with_rng(rng)).is_ok());
        on_stack($kib, || black_box(&PrivateKey::try_from_bytes(sk_bytes)).is_ok());
        on_stack($kib, || sk.to_bytes() == *sk_bytes);
        on_stack($kib, || black_box(&sk.clone()).get_public_key() == *pk);
        on_stack($kib, || sk.try_sign_with_seed(seed, msg, ctx).is_ok());
        on_stack($kib, || sk.try_hash_sign_with_seed(seed, msg, ctx, oid).is_ok());
        on_stack($kib, || sk.try_multipart_sign_with_seed(seed, &[msg], ctx).is_ok());
        on_stack($kib, || black_box(&PublicKey::try_from_bytes(pk_bytes)).is_ok());
        on_stack($kib, || pk.to_bytes() == *pk_bytes);
        on_stack($kib, || pk.verify(msg, sig, ctx));
        on_stack($kib, || pk.hash_verify(msg, hash_sig, ctx, oid));
        on_stack($kib, || pk.multipart_verify(&[msg], sig, ctx));
    };
}

// One test, from the smallest stack to the largest: glibc gives a thread the stack of a finished one,
// even if that is up to four times as large as asked for.
#[test]
fn stack() {
    #[cfg(feature = "ml-dsa-44")]
    {
        check_set!(ml_dsa_44, 128);
    }
    #[cfg(feature = "ml-dsa-65")]
    {
        check_set!(ml_dsa_65, 192);
    }
    #[cfg(feature = "ml-dsa-87")]
    {
        check_set!(ml_dsa_87, 256);
    }
}
