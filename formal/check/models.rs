// The facts of Models.lean, about the Rust library itself:  rustc --edition 2021 -O -C overflow-checks=on check/models.rs && ./models
use std::hint::black_box as b;
use std::panic::catch_unwind as run;
fn chunks(k: usize) -> Vec<u8> {
    let mut v = vec![1u8; 10];
    for (i, c) in v.chunks_mut(4).enumerate().take(k) { c[0] = 10 + i as u8; }
    v
}
fn next(s: &mut [u8]) { for x in s { *x += 1 } }
fn steps(a: u16, s: usize, n: usize) -> Vec<u16> {
    let mut v = vec![];
    for x in (a..).step_by(s).take(n) { v.push(x) }
    v
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    assert!(b(-5i32).abs() == 5 && b(5i32).abs() == 5);
    assert!(run(|| b(i32::MIN).abs()).is_err());
    assert!(b(i32::MIN).wrapping_neg() == i32::MIN && b(100i32).wrapping_neg() == -100);
    assert!(b(1023i32).ilog2() == 9 && b(1024i32).ilog2() == 10 && b(1i32).ilog2() == 0);
    assert!(run(|| b(0i32).ilog2()).is_err() && run(|| b(-1i32).ilog2()).is_err());
    assert!(b(0b00010011u8).reverse_bits() == 0b11001000);
    assert!(u16::try_from(b(65535usize)) == Ok(65535) && u16::try_from(b(65536usize)).is_err());
    assert!(i32::try_from(b(2147483648usize)).is_err() && usize::try_from(b(-1i32)).is_err());
    assert!(b(0x1234567890123456usize).to_le_bytes() == [0x56, 0x34, 0x12, 0x90, 0x78, 0x56, 0x34, 0x12]);
    assert!([1i32, -2, 7].iter().sum::<i32>() == 6 && [0i32; 0].iter().sum::<i32>() == 0);
    assert!(run(|| b([i32::MAX, 1, -1]).iter().sum::<i32>()).is_err());
    assert!(chunks(5) == [10, 1, 1, 1, 11, 1, 1, 1, 12, 1] && chunks(2) == [10, 1, 1, 1, 11, 1, 1, 1, 1, 1]);
    assert!(run(|| b([1u8]).chunks_mut(b(0)).len()).is_err());
    let (mut x, mut v) = (b(5i32), b([3u8, 0, 9]));
    std::array::from_mut(&mut x)[0] = 7;
    next(&mut v);
    next(&mut []);
    assert!(b(x) == 7 && b(v) == [4, 1, 10]);
    assert!(steps(b(0), b(7), b(3)) == [0, 7, 14] && steps(b(5), b(1), b(0)).is_empty());
    assert!(run(|| steps(b(0), b(0), b(3))).is_err() && run(|| steps(b(65535), b(1), b(1))).is_err());
    println!("all hold");
}
