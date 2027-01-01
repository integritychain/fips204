/-
The library models (`Fips204/Models.lean`) on small inputs, failure cases above all. `models.rs` asserts the same facts about the Rust library.
`check.sh` refuses a model that is not named here. Three are parts of others and tested with them: `core.iter.consume` with `fold`, `sum` and `find_map`,
`I32.Insts.CoreIterTraitsAccumSumSharedAI32.sum` with `sum`, and `core.slice.iter.ChunksMut.Insts.CoreIterTraitsIteratorIteratorMutASlice.next` with `take_next`.
-/
import Fips204.Rust.Funs
open Aeneas Aeneas.Std Result fips204

deriving instance Repr for core.result.Result
def is {α : Type} [Repr α] (a b : Result α) : Bool := toString (repr a) == toString (repr b)
def list {α : Type} (l : List α) (h : l.length ≤ 100 := by decide) : Slice α := Slice.from l (by scalar_tac)
def min : Std.I32 := ⟨BitVec.ofInt 32 (-2147483648)⟩
/-- a closure that holds `s` -/
def closure {S A B : Type} (f : S → A → Result (B × S)) : core.ops.function.FnMut S A B :=
  { FnOnceInst := { call_once := fun s a => do let (b, _) ← f s a; ok b }, call_mut := f }
/-- the first n answers of `next` -/
def ask {I X : Type} (next : I → Result (Option X × I)) : ℕ → I → Result (List (Option X))
  | 0, _ => ok []
  | n + 1, it => do
    let (x, it) ← next it
    let l ← ask next n it
    ok (x :: l)
/-- `for x in it { *x = f(*x) }`: what `it` stands for afterwards -/
def each {I X : Type} (next : I → Result (Option X × I × (I → Option X → I))) (f : X → Result X) (it : I) : Result I :=
  loop (fun (it, back) => do
    let (o, it, put) ← next it
    match o with
    | none => ok (ControlFlow.done (back (put it none)))
    | some x => do
      let x ← f x
      ok (ControlFlow.cont (it, fun it => back (put it (some x))))) (it, fun it => it)

#guard !is (ok 5#i32) (ok 6#i32) && !is (ok 5#i32) (fail .panic) && !is (fail .integerOverflow) (fail .panic : Result Std.I32)
#guard is (core.hint.black_box 5#i32) (ok 5#i32)
#guard is (I32.Insts.CoreConvertFromU8.from 255#u8) (ok 255#i32) && is (I32.Insts.CoreConvertFromU8.from 3#u8) (ok 3#i32)
#guard is (core.num.I32.abs (-5)#i32) (ok 5#i32) && is (core.num.I32.abs 7#i32) (ok 7#i32)
#guard is (core.num.I32.abs min) (fail .integerOverflow)
#guard is (core.num.I32.wrapping_neg min) (ok min) && is (core.num.I32.wrapping_neg 100#i32) (ok (-100)#i32)
#guard is (core.num.I32.ilog2 1023#i32) (ok 9#u32) && is (core.num.I32.ilog2 1024#i32) (ok 10#u32) && is (core.num.I32.ilog2 1#i32) (ok 0#u32)
#guard is (core.num.I32.ilog2 0#i32) (fail .panic) && is (core.num.I32.ilog2 (-1)#i32) (fail .panic)
#guard is (core.num.U8.reverse_bits 0b00010011#u8) (ok 0b11001000#u8) && is (core.num.U8.reverse_bits 1#u8) (ok 128#u8)
#guard is (U16.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from 65535#usize) (ok (.Ok 65535#u16))
#guard is (U16.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from 3#usize) (ok (.Ok 3#u16))
#guard is (U16.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from 65536#usize) (ok (.Err ()))
#guard is (I32.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from 2147483647#usize) (ok (.Ok 2147483647#i32))
#guard is (I32.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from 3#usize) (ok (.Ok 3#i32))
#guard is (I32.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from 2147483648#usize) (ok (.Err ()))
#guard is (Usize.Insts.CoreConvertTryFromI32TryFromIntError.try_from 0#i32) (ok (.Ok 0#usize))
#guard is (Usize.Insts.CoreConvertTryFromI32TryFromIntError.try_from 7#i32) (ok (.Ok 7#usize))
#guard is (Usize.Insts.CoreConvertTryFromI32TryFromIntError.try_from (-1)#i32) (ok (.Err ()))
#guard usizeBytes.val * 8 == System.Platform.numBits   -- 8 bytes on the machine that runs this, 4 on a 32-bit target
#guard (core.num.Usize.to_le_bytes ⟨BitVec.ofNat _ 0x0123456789abcdef⟩).val.map (·.val) == [0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01]
#guard is (core.bool.Bool.then_some true 5#i32) (ok (some 5#i32)) && is (core.bool.Bool.then_some false 5#i32) (ok none)
#guard is (core.result.Result.is_err (.Err 5#i32 : core.result.Result Std.I32 Std.I32)) (ok true)
#guard is (core.result.Result.is_err (.Ok 5#i32 : core.result.Result Std.I32 Std.I32)) (ok false)
#guard is (do let a ← core.array.from_ref 5#i32; ok a.val) (ok [5#i32])
#guard is (do let s ← Slice.Insts.CoreConvertAsRefSlice.as_ref (list [5#i32, 7#i32]); ok s.val) (ok [5#i32, 7#i32])
#guard is (do let s ← Shared0T.Insts.CoreConvertAsRef.as_ref (Slice.Insts.CoreConvertAsRefSlice Std.I32) (list [5#i32, 7#i32]); ok s.val) (ok [5#i32, 7#i32])
-- `core::array::from_mut(&mut x)[0] = 7`
#guard is (do let (a, back) ← core.array.from_mut 5#i32; let a ← Array.update a 0#usize 7#i32; ok (back a)) (ok 7#i32)

/-! ## Iterators -/

-- `[1, 2].into_iter()`, asked four times
#guard is (do
  let it ← Array.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter (Array.make 2#usize [1#i32, 2#i32])
  ask core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next 4 it) (ok [some 1#i32, some 2#i32, none, none])
-- an iterator that goes on after its end: `Chain` does not ask the first one again, but the second
def blink : core.iter.traits.iterator.Iterator Std.I32 Std.I32 :=
  { next := fun n => do let m ← n + 1#i32; ok (if n.val % 2 = 1 then some n else none, m) }
#guard is (do
  let it ← core.iter.traits.iterator.Iterator.chain.default blink (core.iter.traits.collect.IntoIterator.Blanket blink) 1#i32 3#i32
  ask (core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next blink blink) 5 it)
  (ok [some 1#i32, some 3#i32, none, some 5#i32, none])
-- `fold(9, |a, x| { n *= 2; a * n - x })` from n = 1: the closure keeps n from one call to the next
def fold (l : List Std.I32) (h : l.length ≤ 100 := by decide) : Result Std.I32 :=
  core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.fold (closure fun (n : Std.I32) ((a, x) : Std.I32 × Std.I32) => do
    let n ← n * 2#i32
    let y ← a * n
    let y ← y - x
    ok (y, n)) { slice := list l h, i := 0 } 9#i32 1#i32
#guard is (fold [3#i32, 1#i32]) (ok 59#i32) && is (fold []) (ok 9#i32) && is (fold [2147483647#i32, 3#i32, 0#i32]) (fail .integerOverflow)
def sum (l : List Std.I32) (h : l.length ≤ 100 := by decide) : Result Std.I32 :=
  core.iter.traits.iterator.Iterator.sum.default (core.iter.traits.iterator.IteratorSliceIter Std.I32) I32.Insts.CoreIterTraitsAccumSumSharedAI32
    { slice := list l h, i := 0 }
#guard is (sum [1#i32, (-2)#i32, 7#i32]) (ok 6#i32) && is (sum []) (ok 0#i32)
#guard is (sum [2147483647#i32, 1#i32, (-1)#i32]) (fail .integerOverflow)
-- `find_map(|x| { n += 1; (*x > 2).then_some(n * x) })`, asked twice, each time from n = 0
def find (l : List Std.I32) (h : l.length ≤ 100 := by decide) : Result (List (Option Std.I32)) :=
  ask (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.find_map (closure fun (n x : Std.I32) => do
    let n ← n + 1#i32
    let y ← n * x
    ok (if x.val > 2 then some y else none, n)) · 0#i32) 2 { slice := list l h, i := 0 }
#guard is (find [1#i32, 5#i32, 7#i32]) (ok [some 10#i32, some 7#i32]) && is (find [1#i32]) (ok [none, none])
-- `for (i, c) in v.chunks_mut(4).enumerate().take(k) { for x in c { *x += 10 * (i + 1) } }` on 0 to 9: the last chunk is shorter
def chunks (k : Std.Usize) : Result (List ℕ) := do
  let (c, b0) ← core.slice.Slice.chunks_mut (list (List.range 10)) 4#usize
  let (e, b1) ← core.slice.iter.ChunksMut.enumerate c
  let (t, b2) ← core.slice.iter.ChunksMut.take e k
  let t ← each core.slice.iter.ChunksMut.take_next (fun (i, c) => ok (i, c.setSlice! 0 (c.val.map (· + 10 * (i.val + 1))))) t
  ok (b0 (b1 (b2 t))).val
#guard is (chunks 5#usize) (ok [10, 11, 12, 13, 24, 25, 26, 27, 38, 39]) && is (chunks 2#usize) (ok [10, 11, 12, 13, 24, 25, 26, 27, 8, 9])
#guard is (do let (c, _) ← core.slice.Slice.chunks_mut (list [1#u8]) 0#usize; ok c.pos) (fail .panic)
-- `for x in s { *x += 1 }`, for `s: &mut [u8]`
def next (s : Slice Std.U8) : Result (List ℕ) := do
  let (it, back) ← MutASlice.Insts.CoreIterTraitsCollectIntoIteratorMutATIterMut.into_iter s
  let it ← each core.slice.iter.IteratorIterMut.next (· + 1#u8) it
  ok ((back it).val.map (·.val))
#guard is (next (list [3#u8, 0#u8, 9#u8])) (ok [4, 1, 10]) && is (next (list [])) (ok [])
-- `for (i, x) in s.iter_mut().enumerate() { *x += i }`
def number (s : Slice Std.Usize) : Result (List ℕ) := do
  let (it, b0) ← core.slice.Slice.iter_mut s
  let (e, b1) ← core.slice.iter.IterMut.enumerate it
  let e ← each core.slice.iter.IterMut.enumerate_next (fun (i, x) => do let x ← x + i; ok (i, x)) e
  ok ((b0 (b1 e)).val.map (·.val))
#guard is (number (list [10#usize, 20#usize, 30#usize])) (ok [10, 21, 32])
-- `(a..).step_by(s).take(n)`, asked four times. After an item the library of Aeneas skips to the next one at once, Rust when it is asked for it: the
-- model can fail one item early, never late
def steps (a : Std.U16) (s n : Std.Usize) : Result (List (Option Std.U16)) := do
  let inst : core.iter.traits.iterator.Iterator (core.ops.range.RangeFrom Std.U16) Std.U16 :=
    { next := core.ops.range.RangeFrom.Insts.CoreIterTraitsIteratorIterator.next core.iter.range.StepU16 }
  let it ← core.iter.traits.iterator.Iterator.step_by.trait_default inst { start := a } s
  let it ← core.iter.traits.iterator.Iterator.take.trait_default (core.iter.traits.iterator.IteratorStepBy inst) it n
  ask (core.iter.adapters.take.IteratorTake.next (core.iter.traits.iterator.IteratorStepBy inst)) 4 it
#guard is (steps 0#u16 7#usize 3#usize) (ok [some 0#u16, some 7#u16, some 14#u16, none]) && is (steps 5#u16 1#usize 0#usize) (ok [none, none, none, none])
#guard is (steps 0#u16 0#usize 3#usize) (fail .panic) && is (steps 65535#u16 1#usize 1#usize) (fail .integerOverflow)

/-! ## `zeroize` -/

#guard is (zeroize.Zeroize.Blanket.zeroize I32.Insts.ZeroizeDefaultIsZeroes 5#i32) (ok 0#i32)
#guard is (do let a ← Array.Insts.ZeroizeZeroize.zeroize (zeroize.Zeroize.Blanket U8.Insts.ZeroizeDefaultIsZeroes) (Array.make 2#usize [3#u8, 4#u8]); ok a.val)
  (ok [0#u8, 0#u8])
#guard is (do let s ← Slice.Insts.ZeroizeZeroize.zeroize U8.Insts.ZeroizeDefaultIsZeroes (list [3#u8, 4#u8]); ok s.val) (ok [0#u8, 0#u8])
-- `let mut z = Zeroizing::new(5); let a = *z; *z = 7; (a, *z)`
#guard is (do
  let inst := zeroize.Zeroize.Blanket I32.Insts.ZeroizeDefaultIsZeroes
  let z ← zeroize.Zeroizing.new inst 5#i32
  let a ← zeroize.Zeroizing.Insts.CoreOpsDerefDeref.deref inst z
  let (_, back) ← zeroize.Zeroizing.Insts.CoreOpsDerefDerefMut.deref_mut inst z
  let b ← zeroize.Zeroizing.Insts.CoreOpsDerefDeref.deref inst (back 7#i32)
  ok (a, b)) (ok (5#i32, 7#i32))
