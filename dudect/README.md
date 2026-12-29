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
December 28, 2026
13th Gen Intel® Core™ i7-13700K × 24  Circa 2022  Rust 1.100.1  fips204 v0.6.0

$ cd dudect  # this directory
$ cargo +stable clean
     Removed 379 files, 157.9MiB total
$ time RUSTFLAGS="-C target-cpu=native" taskset -c 12 cargo +stable run --release  # A ~9 minute run on one P-core

...
    Finished `release` profile [optimized + debuginfo] target(s) in 17.45s
     Running `target/release/fips204-dudect`

running 1 bench
bench keygen_and_sign seeded with 0x1915c69a539d596c
bench keygen_and_sign ... : n == +0.446M, max t = +1.89964, max tau = +0.00284, (5/tau)^2 = 3091360

dudect benches complete


real	8m35.303s
user	8m33.798s
sys	0m1.376s
~~~
