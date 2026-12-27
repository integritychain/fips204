// No call may leave a secret behind, on the stack or in the registers, whether it succeeds or not.
// Here each call runs with several keys, seeds and messages, at the same addresses and on a stack
// filled with a pattern. What it leaves must be the same every time: a word that differs depends on
// a secret. The stack is copied right after the call: to look at the result, or to drop it, would
// overwrite part of what the call left.
//
// What a call leaves depends on the compiler, so CI runs this at every opt-level. Reading the stack
// below the caller is outside of what Rust defines, so Miri skips this. Skip it also with the address
// sanitizer, which makes every call use more stack.
#![cfg(not(miri))]

use fips204::pre_hash::SHA2_256;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use rand_core::{CryptoRng, Error, RngCore};
use std::hint::black_box;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// The stack that is looked at, in words, and how far below the caller it begins: the functions that
/// fill and copy it use some of it themselves
const WORDS: usize = 1 << 17;
const GAP: usize = 1 << 10;
const PATTERN: u64 = 0xA5A5_A5A5_A5A5_A5A5;

/// The registers before and after a call
static REGISTERS: [[AtomicUsize; 272]; 2] = [const { [const { AtomicUsize::new(0) }; 272] }; 2];
/// The number of the run. It is not a local variable, because a call can save the register that such
/// a variable is in.
static RUN: AtomicUsize = AtomicUsize::new(0);

/// Saves the registers that a call may change
#[inline(always)]
fn save_registers(after: usize) {
    let _p = REGISTERS[after].as_ptr();
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "mov [r12], rax", "mov [r12 + 8], rcx", "mov [r12 + 16], rdx", "mov [r12 + 24], rsi",
            "mov [r12 + 32], rdi", "mov [r12 + 40], r8", "mov [r12 + 48], r9", "mov [r12 + 56], r10",
            "mov [r12 + 64], r11", in("r12") _p, options(nostack));
        macro_rules! save {
            ($move:literal $kind:literal $($n:literal)+) => {
                core::arch::asm!($(concat!($move, " [r12 + 128 + 64 * ", $n, "], ", $kind, $n),)+
                    in("r12") _p, options(nostack))
            };
        }
        // With AVX-512, the C library copies through registers from 16 on
        if is_x86_feature_detected!("avx512f") {
            save!("vmovups" "zmm" 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15
                16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
        } else if is_x86_feature_detected!("avx") {
            save!("vmovups" "ymm" 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
        } else {
            save!("movups" "xmm" 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
        }
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(
            "stp x0, x1, [x20]", "stp x2, x3, [x20, 16]", "stp x4, x5, [x20, 32]",
            "stp x6, x7, [x20, 48]", "stp x8, x9, [x20, 64]", "stp x10, x11, [x20, 80]",
            "stp x12, x13, [x20, 96]", "stp x14, x15, [x20, 112]", "stp x16, x17, [x20, 128]",
            "stp q0, q1, [x20, 144]", "stp q2, q3, [x20, 176]", "stp q4, q5, [x20, 208]",
            "stp q6, q7, [x20, 240]", "stp q8, q9, [x20, 272]", "stp q10, q11, [x20, 304]",
            "stp q12, q13, [x20, 336]", "stp q14, q15, [x20, 368]", "stp q16, q17, [x20, 400]",
            "stp q18, q19, [x20, 432]", "stp q20, q21, [x20, 464]", "stp q22, q23, [x20, 496]",
            "stp q24, q25, [x20, 528]", "stp q26, q27, [x20, 560]", "stp q28, q29, [x20, 592]",
            "stp q30, q31, [x20, 624]", in("x20") _p, options(nostack));
    }
}

/// Fills the stack below the caller with the pattern, or copies it
#[inline(never)]
fn stack(copy: Option<&mut [u64]>) {
    let here = 0u64;
    let top = black_box(&raw const here).cast_mut();
    match copy {
        None => (GAP..WORDS).for_each(|i| unsafe { top.wrapping_sub(i).write_volatile(PATTERN) }),
        Some(c) => (GAP..WORDS).for_each(|i| c[i] = unsafe { top.wrapping_sub(i).read_volatile() }),
    }
}

/// Runs `call` so far down that `stack()` sees all that it leaves, and nothing of this test runs there
#[inline(never)]
fn run<T>(call: impl FnOnce() -> T) -> T {
    #[inline(never)]
    fn below<T>(call: impl FnOnce() -> T) -> T { call() }

    let room = [0u64; 2 * GAP];
    black_box(&room);
    below(call)
}

/// Runs `call` on the pattern, and copies what it leaves
fn watch<T>(left: &mut [u64], call: impl FnOnce() -> T) -> T {
    stack(None);
    save_registers(0);
    let result = run(call);
    save_registers(1);
    stack(Some(left));
    result
}

/// Puts the input of the next run in `input`. It is apart from the call, as `compare()` is, so that
/// no register still holds the number of the run or a pointer that depends on it.
#[inline(never)]
fn next<I: Clone>(inputs: &[I], input: &mut I) -> bool {
    // The first run is not compared: a program can load a function when it first calls it
    let run = RUN.fetch_add(1, Relaxed);
    inputs.get(run.saturating_sub(1)).map(|i| input.clone_from(i)).is_some()
}

/// Notes the words that differ from those of the first run
#[inline(never)]
fn compare(first: &mut [u64], left: &mut [u64], differ: &mut Vec<usize>) {
    assert_eq!(left[WORDS - 1], PATTERN, "the call needs more stack than this looks at");
    // A register that the call has not changed is not what it leaves
    for (i, before) in REGISTERS[0].iter().enumerate() {
        let after = REGISTERS[1][i].load(Relaxed);
        left[i] = if after == before.load(Relaxed) { first[i] } else { after as u64 };
    }
    if RUN.load(Relaxed) <= 2 {
        first.copy_from_slice(left);
    }
    differ.extend((0..WORDS).filter(|&i| first[i] != left[i]));
}

/// The words that depend on the input of `call`, of those that it leaves: the registers, and from
/// `GAP` on the stack
fn differences<I: Clone>(inputs: &[I], input: &mut I, call: &dyn Fn(&I, &mut [u64])) -> Vec<usize> {
    let (mut first, mut left, mut differ) = (vec![0; WORDS], vec![0; WORDS], vec![]);
    RUN.store(0, Relaxed);
    while next(inputs, input) {
        call(input, &mut left);
        compare(&mut first, &mut left, &mut differ);
    }
    differ
}

/// A random number generator that gives `.0`, or half of it and then an error
struct Rng<'a>(&'a [u8; 32], bool);
impl CryptoRng for Rng<'_> {}
impl RngCore for Rng<'_> {
    fn next_u32(&mut self) -> u32 { unimplemented!() }
    fn next_u64(&mut self) -> u64 { unimplemented!() }
    fn fill_bytes(&mut self, _: &mut [u8]) { unimplemented!() }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Error> {
        let len = if self.1 { 32 } else { 16 };
        out[..len].copy_from_slice(&self.0[..len]);
        if self.1 {
            Ok(())
        } else {
            Err(NonZeroU32::MAX.into())
        }
    }
}

macro_rules! check {
    ($set:ident; $($(#[$if:meta])? $name:literal, |$i:ident| $call:expr, |$r:ident| $then:expr;)*) => {{
        use fips204::$set::{PrivateKey, PublicKey, KG, SIG_LEN, SK_LEN};
        #[derive(Clone)]
        struct Input {
            seed: [u8; 32],
            msg: [u8; 32],
            pk: PublicKey,
            sk: PrivateKey,
            sk_bytes: [u8; SK_LEN],
            bad_bytes: [u8; SK_LEN],
            sig: [u8; SIG_LEN],
            hash_sig: [u8; SIG_LEN],
        }
        let inputs: Vec<Input> = (1..=4u8)
            .map(|n| {
                let (seed, msg) = ([n; 32], [n + 100; 32]);
                let (pk, sk) = KG::keygen_from_seed(&seed);
                let sk_bytes = *sk.to_bytes();
                let mut bad_bytes = sk_bytes;
                bad_bytes[SK_LEN - 1] ^= 1;
                let sig = sk.try_sign_with_seed(&seed, &msg, &[]).unwrap();
                let rng = &mut Rng(&seed, true);
                let hash_sig = sk.try_hash_sign_with_rng(rng, &msg, &[], &SHA2_256).unwrap();
                Input { seed, msg, pk, sk, sk_bytes, bad_bytes, sig, hash_sig }
            })
            .collect();
        let mut input = Box::new(inputs[0].clone());
        // A copy that stays must be found
        let copy = |i: &Input, left: &mut [u64]| watch(left, || _ = black_box(&{ i.seed }));
        assert!(!differences(&inputs, &mut input, &copy).is_empty());
        $(
            $(#[$if])?
            {
                let call = |$i: &Input, left: &mut [u64]| {
                    let $r = &watch(left, || $call);
                    $then
                };
                let left = differences(&inputs, &mut input, &call);
                assert_eq!(left, [0; 0], "words left by {} of {}", $name, stringify!($set));
            }
        )*
    }};
}

macro_rules! check_set {
    ($set:ident) => {
        check! { $set;
            "load", |i| PrivateKey::try_from_bytes(&i.sk_bytes), |r| assert!(r.is_ok());
            "load, t0 changed", |i| PrivateKey::try_from_bytes(&i.bad_bytes), |r| assert!(r.is_err());
            "to_bytes", |i| i.sk.to_bytes(), |r| assert!(r[..] == i.sk_bytes);
            // The copy goes through registers, and dropping the key overwrites them
            "to_bytes, copy and drop", |i| { let sk = i.sk.clone(); *sk.to_bytes() },
                |r| assert!(*r == i.sk_bytes);
            "clone", |i| i.sk.clone(), |r| assert!(r.get_public_key() == i.pk);
            "clone_from and drop", |i| i.sk.clone().clone_from(&i.sk), |_r| ();
            "get_public_key", |i| i.sk.get_public_key(), |r| assert!(*r == i.pk);
            "keygen_from_seed", |i| KG::keygen_from_seed(&i.seed), |r| assert!(r.0 == i.pk);
            "keygen_with_rng", |i| KG::try_keygen_with_rng(&mut Rng(&i.seed, true)),
                |r| assert!(r.as_ref().is_ok_and(|keys| keys.0 == i.pk));
            "keygen_with_rng, no bytes", |i| KG::try_keygen_with_rng(&mut Rng(&i.seed, false)),
                |r| assert!(r.is_err());
            "sign_with_seed", |i| i.sk.try_sign_with_seed(&i.seed, &i.msg, &[]),
                |r| assert!(*r == Ok(i.sig));
            "sign_with_rng, no bytes",
                |i| i.sk.try_sign_with_rng(&mut Rng(&i.seed, false), &i.msg, &[]),
                |r| assert!(r.is_err());
            "sign, context too long", |i| i.sk.try_sign_with_seed(&i.seed, &i.msg, &[0; 256]),
                |r| assert!(r.is_err());
            "multipart_sign", |i| i.sk.try_multipart_sign_with_seed(&i.seed, &[&i.msg], &[]),
                |r| assert!(*r == Ok(i.sig));
            "hash_sign", |i| i.sk.try_hash_sign_with_seed(&i.seed, &i.msg, &[], &SHA2_256),
                |r| assert!(*r == Ok(i.hash_sig));
            "hash_sign_with_rng, no bytes",
                |i| i.sk.try_hash_sign_with_rng(&mut Rng(&i.seed, false), &i.msg, &[], &SHA2_256),
                |r| assert!(r.is_err());
            "verify", |i| i.pk.verify(&i.msg, &i.sig, &[]), |r| assert!(*r);
            "verify, other message", |i| i.pk.verify(&i.seed, &i.sig, &[]), |r| assert!(!*r);
            "multipart_verify", |i| i.pk.multipart_verify(&[&i.msg], &i.sig, &[]), |r| assert!(*r);
            "hash_verify", |i| i.pk.hash_verify(&i.msg, &i.hash_sig, &[], &SHA2_256),
                |r| assert!(*r);
            // With random bytes of the operating system, which are different in each run
            #[cfg(feature = "default-rng")]
            "keygen", |_i| KG::try_keygen(), |r| assert!(r.is_ok());
            #[cfg(feature = "default-rng")]
            "sign", |i| i.sk.try_sign(&i.msg, &[]), |r| assert!(r.is_ok());
            #[cfg(feature = "default-rng")]
            "multipart_sign, random", |i| i.sk.try_multipart_sign(&[&i.msg], &[]),
                |r| assert!(r.is_ok());
            #[cfg(feature = "default-rng")]
            "hash_sign, random", |i| i.sk.try_hash_sign(&i.msg, &[], &SHA2_256),
                |r| assert!(r.is_ok());
        }
    };
}

// One test, because the registers and the number of the run are in static variables
#[test]
fn calls_leave_no_secret() {
    #[cfg(feature = "ml-dsa-44")]
    check_set!(ml_dsa_44);
    #[cfg(feature = "ml-dsa-65")]
    check_set!(ml_dsa_65);
    #[cfg(feature = "ml-dsa-87")]
    check_set!(ml_dsa_87);
}
