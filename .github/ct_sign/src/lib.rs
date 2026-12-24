//! Instantiates signing, so that `ct_guard.py` can read the compiled code.
#![no_std]
use fips204::traits::Signer;

macro_rules! sign {
    ($m:ident) => {
        pub mod $m {
            use super::Signer;
            use fips204::$m::{PrivateKey, SIG_LEN};

            pub fn sign(sk: &PrivateKey, rnd: &[u8; 32], m: &[u8]) -> Option<[u8; SIG_LEN]> {
                sk.try_sign_with_seed(rnd, m, &[]).ok()
            }
        }
    };
}
sign!(ml_dsa_44);
sign!(ml_dsa_65);
sign!(ml_dsa_87);
