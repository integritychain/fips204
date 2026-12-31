// What Claim.lean assumes about SHAKE, tested: the three functions of src/hashing.rs that the proof does not look into, and what `shake256_wiped` calls of the
// crate sha3, give what FIPS 202 says, whatever the pieces in which the input comes and the output is read. check.sh runs this file as a module of its copy of
// the crate.
extern crate std;
use super::hashing::{g128_xof, h256_xof, h256_xof_two, shake256_wiped};
use sha3::digest::XofReader;
use std::{vec, vec::Vec};

/// Keccak-f[1600]; lane (x, y) is a[x][y]
fn keccak(a: &mut [[u64; 5]; 5]) {
    let mut lfsr = 1u8;
    for _ in 0..24 {
        let c = a.map(|x| x.iter().fold(0, |s, lane| s ^ lane));
        for x in 0..5 { for y in 0..5 { a[x][y] ^= c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1) } }
        let (mut x, mut y, mut lane) = (1, 0, a[1][0]);
        for t in 1..25 {
            (x, y) = (y, (2 * x + 3 * y) % 5);
            (lane, a[x][y]) = (a[x][y], lane.rotate_left(t * (t + 1) / 2 % 64));
        }
        let b = *a;
        for x in 0..5 { for y in 0..5 { a[x][y] ^= !b[(x + 1) % 5][y] & b[(x + 2) % 5][y] } }
        for j in 0..7 {
            a[0][0] ^= u64::from(lfsr & 1) << ((1 << j) - 1);
            lfsr = lfsr << 1 ^ (lfsr >> 7) * 0x71;
        }
    }
}
/// the first n bytes of SHAKE, for a rate in bytes
fn shake(rate: usize, m: &[u8], n: usize) -> Vec<u8> {
    let mut p = [m, &[0x1f]].concat();
    p.resize(p.len().next_multiple_of(rate), 0);
    *p.last_mut().unwrap() |= 0x80;
    let mut a = [[0; 5]; 5];
    for block in p.chunks(rate) {
        for (i, lane) in block.chunks(8).enumerate() { a[i % 5][i / 5] ^= u64::from_le_bytes(lane.try_into().unwrap()) }
        keccak(&mut a);
    }
    let mut out = vec![];
    while out.len() < n {
        for i in 0..rate / 8 { out.extend(a[i % 5][i / 5].to_le_bytes()) }
        keccak(&mut a);
    }
    out.truncate(n);
    out
}
/// the first n bytes of a stream, read in pieces of many sizes
fn read(mut r: impl XofReader, n: usize, mut size: usize) -> Vec<u8> {
    let (mut out, mut at) = (vec![0; n], 0);
    while at < n {
        let end = n.min(at + size);
        r.read(&mut out[at..end]);
        (at, size) = (end, (size * 7 + 3) % 300);
    }
    out
}

#[test]
fn pieces() {
    assert!(shake(136, b"", 4) == [0x46, 0xb9, 0xdd, 0x2b] && shake(168, b"", 4) == [0x7f, 0x9c, 0x2b, 0xa4]);
    let m: Vec<u8> = (0..5000u32).map(|i| (i * 167 + i / 256) as u8).collect();
    for len in (0..=420).chain([832, 1088, 1312, 1952, 2592, 2720, 4096, 4999]) {
        for cut in [0, 1, len / 3, len / 2, len - len.min(1), len, 135, 136, 137, 168, 272].map(|cut| cut.min(len)) {
            let (all, half) = (&m[..len], cut + (len - cut) / 2);
            let parts = [&m[..cut], &m[cut..half], &m[half..len]];
            let many: Vec<_> = all.chunks(cut + 1).collect();
            let n = (len * 31 + cut) % 500 + if len % 3 == 0 { 640 } else { 0 };
            let size = 1 + (len + cut) % 290;
            let (h, g) = (shake(136, all, n), shake(168, all, n));
            assert!(read(h256_xof(&many), n, size) == h && read(h256_xof(&parts), n, size) == h);
            assert!(read(h256_xof_two(&parts[..1], &parts[1..]), n, size) == h);
            assert!(read(h256_xof_two(&[], &many), n, size) == h && read(h256_xof_two(&many, &[]), n, size) == h);
            assert!(read(g128_xof(&many), n, size) == g && read(g128_xof(&parts), n, size) == g);
            let mut out = vec![0; n];
            shake256_wiped(parts, &mut out);
            assert!(out == h);
        }
    }
}

/// More than 4 GiB: a length does not fit 32 bits. Nothing is written to them, so they take no memory. The hash is from Python:
/// `h = hashlib.shake_256(); [h.update(bytes(2**20)) for _ in range(2**12)]; h.update(bytes(10)); h.digest(8)`
#[test]
fn long_message() {
    let m = vec![0; (1 << 32) + 10];
    assert!(read(h256_xof_two(&[], &[&m]), 8, 8) == [0xe8, 0x5b, 0x19, 0x48, 0xf9, 0x13, 0x57, 0xd1]);
}
