Constant-time measurement of `fips204` key generation and signing with
[dudect-bencher](https://docs.rs/dudect-bencher/0.6.0/dudect_bencher/). Each sample generates an
ML-DSA-44 key pair and signs a fixed message with it, five times. The `dudect` feature's
`dudect_keygen_sign_with_rng` makes each signature a single attempt and removes timing variation
that comes only from non-secret data, such as rejection sampling of values derived from rho. The two
classes use different fixed seeds and signing randomness (every byte 0xAA, or every byte 0x55) and
come in random order, so a timing difference between two keys shows up as a large t-value.
Results depend on the machine and configuration; they are evidence, not proof.

Depends on crates.io `dudect-bencher` 0.6 and `rand_core` 0.6.4, the same RNG
line as `fips204`.

> t-values greater than 5 are generally considered a good indication that the function is not constant time. t-values less than 5 does not necessarily imply that the function is constant-time, since there may be other input distributions under which the function behaves significantly differently.

~~~
December 29, 2026
13th Gen Intel® Core™ i7-13700K × 24  Circa 2022  Rust 1.101.0  fips204 v0.6.0

$ cd dudect  # this directory
$ cargo +1.101.0 clean
     Removed 0 files
$ time RUSTFLAGS="-C target-cpu=native" taskset -c 12 cargo +1.101.0 run --release  # A ~9 minute run on one P-core

...
    Finished `release` profile [optimized + debuginfo] target(s) in 17.33s
     Running `target/release/fips204-dudect`

running 1 bench
bench keygen_and_sign seeded with 0x9a9314b71f28d7a6
bench keygen_and_sign ... : n == +0.446M, max t = +1.82706, max tau = +0.00273, (5/tau)^2 = 3342566

dudect benches complete


real	8m43.021s
user	8m41.518s
sys	0m1.354s
~~~
