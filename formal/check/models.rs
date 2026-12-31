// The facts of Models.lean, about Rust's library and `zeroize` themselves. check.sh runs this file among the tests of its copy of the crate, with overflow checks on.
use std::hint::black_box as b;
use std::panic::catch_unwind as run;
use zeroize::{Zeroize, Zeroizing};

/// the first N answers of `next`
fn ask<I: Iterator, const N: usize>(mut it: I) -> [Option<I::Item>; N] { std::array::from_fn(|_| it.next()) }
/// goes on after its end
struct Blink(i32);
impl Iterator for Blink {
    type Item = i32;
    fn next(&mut self) -> Option<i32> { self.0 += 1; (self.0 % 2 == 0).then_some(self.0 - 1) }
}
fn fold(l: &[i32]) -> i32 { let mut n = 1; l.iter().fold(9, |a, x| { n *= 2; a * n - x }) }
fn find(l: &[i32]) -> [Option<i32>; 2] {
    let mut it = l.iter();
    [0; 2].map(|mut n| it.find_map(|x| { n += 1; (*x > 2).then_some(n * x) }))
}
fn chunks(k: usize) -> [u8; 10] {
    let mut v = std::array::from_fn(|i| i as u8);
    for (i, c) in v.chunks_mut(4).enumerate().take(k) { for x in c { *x += 10 * (i as u8 + 1) } }
    v
}
fn next(s: &mut [u8]) { for x in s { *x += 1 } }
fn steps(a: u16, s: usize, n: usize) -> [Option<u16>; 4] { ask((a..).step_by(s).take(n)) }

#[test]
fn numbers() {
    assert!(b(5i32) == 5 && i32::from(b(255u8)) == 255 && i32::from(b(3u8)) == 3);
    assert!(b(-5i32).abs() == 5 && b(7i32).abs() == 7);
    assert!(run(|| b(i32::MIN).abs()).is_err());
    assert!(b(i32::MIN).wrapping_neg() == i32::MIN && b(100i32).wrapping_neg() == -100);
    assert!(b(1023i32).ilog2() == 9 && b(1024i32).ilog2() == 10 && b(1i32).ilog2() == 0);
    assert!(run(|| b(0i32).ilog2()).is_err() && run(|| b(-1i32).ilog2()).is_err());
    assert!(b(0b00010011u8).reverse_bits() == 0b11001000 && b(1u8).reverse_bits() == 128);
    assert!(u16::try_from(b(65535usize)) == Ok(65535) && u16::try_from(b(3usize)) == Ok(3) && u16::try_from(b(65536usize)).is_err());
    assert!(i32::try_from(b(2147483647usize)) == Ok(2147483647) && i32::try_from(b(3usize)) == Ok(3) && i32::try_from(b(2147483648usize)).is_err());
    assert!(usize::try_from(b(0i32)) == Ok(0) && usize::try_from(b(7i32)) == Ok(7) && usize::try_from(b(-1i32)).is_err());
    assert!(b(0x0123456789abcdefusize).to_le_bytes() == [0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01]);
}

#[test]
fn values() {
    assert!(b(true).then_some(5) == Some(5) && b(false).then_some(5).is_none());
    assert!(b(Err::<i32, i32>(5)).is_err() && !b(Ok::<i32, i32>(5)).is_err());
    let mut x = b(5i32);
    assert!(std::array::from_ref(&x) == &[5]);
    let s = &b([5, 7])[..];
    assert!(<[i32] as AsRef<[i32]>>::as_ref(s) == [5, 7] && <&[i32] as AsRef<[i32]>>::as_ref(&s) == [5, 7]);
    std::array::from_mut(&mut x)[0] = 7;
    assert!(x == 7);
}

#[test]
fn iterators() {
    assert!(ask(b([1, 2]).into_iter()) == [Some(1), Some(2), None, None]);
    assert!(ask(Blink(b(1)).chain(Blink(b(3)))) == [Some(1), Some(3), None, Some(5), None]);
    assert!(fold(&b([3, 1])) == 59 && fold(&[]) == 9 && run(|| fold(&b([i32::MAX, 3, 0]))).is_err());
    assert!(b([1, -2, 7]).iter().sum::<i32>() == 6 && [0i32; 0].iter().sum::<i32>() == 0);
    assert!(run(|| b([i32::MAX, 1, -1]).iter().sum::<i32>()).is_err());
    assert!(find(&b([1, 5, 7])) == [Some(10), Some(7)] && find(&b([1])) == [None; 2]);
    assert!(chunks(b(5)) == [10, 11, 12, 13, 24, 25, 26, 27, 38, 39] && chunks(b(2)) == [10, 11, 12, 13, 24, 25, 26, 27, 8, 9]);
    assert!(run(|| b([1u8]).chunks_mut(b(0)).len()).is_err());
    let (mut v, mut w) = (b([3u8, 0, 9]), b([10usize, 20, 30]));
    next(&mut v);
    next(&mut []);
    for (i, x) in w.iter_mut().enumerate() { *x += i }
    assert!(v == [4, 1, 10] && w == [10, 21, 32]);
    assert!(steps(b(0), b(7), b(3)) == [Some(0), Some(7), Some(14), None] && steps(b(5), b(1), b(0)) == [None; 4]);
    assert!(run(|| steps(b(0), b(0), b(3))).is_err() && run(|| steps(b(65535), b(1), b(1))).is_err());
}

#[test]
fn zeroizing() {
    let (mut n, mut a, mut s) = (b(5i32), b([3u8, 4]), b([3u8, 4]));
    n.zeroize();
    a.zeroize();
    s[..].zeroize();
    assert!(n == 0 && a == [0; 2] && s == [0; 2]);
    let mut z = Zeroizing::new(b(5i32));
    let before = *z;
    *z = 7;
    assert!(before == 5 && *z == 7);
}
