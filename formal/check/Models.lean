/-
The library models (`Fips204/Models.lean`) on small inputs, failure cases above all. `models.rs` asserts the same facts about the Rust library.
-/
import Fips204.Models
open Aeneas Aeneas.Std Result

deriving instance Repr for core.result.Result
def is {α : Type} [Repr α] (a b : Result α) : Bool := toString (repr a) == toString (repr b)
def list {α : Type} (l : List α) (h : l.length ≤ 100 := by decide) : Slice α := Slice.from l (by scalar_tac)
def min : Std.I32 := ⟨BitVec.ofInt 32 (-2147483648)⟩
def sum (l : List Std.I32) (h : l.length ≤ 100 := by decide) : Result Std.I32 :=
  I32.Insts.CoreIterTraitsAccumSumSharedAI32.sum (core.iter.traits.iterator.IteratorSliceIter Std.I32) { slice := list l h, i := 0 }

#guard is (core.num.I32.abs (-5)#i32) (ok 5#i32) && is (core.num.I32.abs 5#i32) (ok 5#i32)
#guard is (core.num.I32.abs min) (fail .integerOverflow)
#guard is (core.num.I32.wrapping_neg min) (ok min) && is (core.num.I32.wrapping_neg 100#i32) (ok (-100)#i32)
#guard is (core.num.I32.ilog2 1023#i32) (ok 9#u32) && is (core.num.I32.ilog2 1024#i32) (ok 10#u32) && is (core.num.I32.ilog2 1#i32) (ok 0#u32)
#guard is (core.num.I32.ilog2 0#i32) (fail .panic) && is (core.num.I32.ilog2 (-1)#i32) (fail .panic)
#guard is (core.num.U8.reverse_bits 0b00010011#u8) (ok 0b11001000#u8)
#guard is (U16.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from 65535#usize) (ok (.Ok 65535#u16))
#guard is (U16.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from 65536#usize) (ok (.Err ()))
#guard is (I32.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from 2147483648#usize) (ok (.Err ()))
#guard is (Usize.Insts.CoreConvertTryFromI32TryFromIntError.try_from (-1)#i32) (ok (.Err ()))
#guard (core.num.Usize.to_le_bytes ⟨BitVec.ofNat _ 0x1234567890123456⟩).val.map (·.val) == [0x56, 0x34, 0x12, 0x90, 0x78, 0x56, 0x34, 0x12]
#guard is (sum [1#i32, (-2)#i32, 7#i32]) (ok 6#i32) && is (sum []) (ok 0#i32)
#guard is (sum [2147483647#i32, 1#i32, (-1)#i32]) (fail .integerOverflow)
-- `for (i, c) in v.chunks_mut(4).enumerate().take(k) { c[0] = 10 + i }` on ten items: the last chunk is shorter
def chunks (k : Std.Usize) : Result (List ℕ) := do
  let (c, b0) ← core.slice.Slice.chunks_mut (list (List.replicate 10 1#u8)) 4#usize
  let (e, b1) ← core.slice.iter.ChunksMut.enumerate c
  let (t, b2) ← core.slice.iter.ChunksMut.take e k
  let r ← loop (fun (t, back) => do
    let (o, t, next) ← core.slice.iter.ChunksMut.take_next t
    match o with
    | none => ok (ControlFlow.done (back (next t none)))
    | some (i, c) => do
      let c ← Slice.update c 0#usize ⟨BitVec.ofNat 8 (10 + i.val)⟩
      ok (ControlFlow.cont (t, fun t => back (next t (some (i, c)))))) (t, fun t => t)
  ok ((b0 (b1 (b2 r))).val.map (·.val))
#guard is (chunks 5#usize) (ok [10, 1, 1, 1, 11, 1, 1, 1, 12, 1]) && is (chunks 2#usize) (ok [10, 1, 1, 1, 11, 1, 1, 1, 1, 1])
#guard is (do let (c, _) ← core.slice.Slice.chunks_mut (list [1#u8]) 0#usize; ok c.pos) (fail .panic)
-- `core::array::from_mut(&mut x)[0] = 7`
#guard is (do let (a, back) ← core.array.from_mut 5#i32; let a ← Array.update a 0#usize 7#i32; ok (back a)) (ok 7#i32)
-- `for x in s { *x += 1 }`, for `s: &mut [u8]`
def next (s : Slice Std.U8) : Result (List ℕ) := do
  let (it, b) ← MutASlice.Insts.CoreIterTraitsCollectIntoIteratorMutATIterMut.into_iter s
  let r ← loop (fun (it, back) => do
    let (o, it, put) ← core.slice.iter.IteratorIterMut.next it
    match o with
    | none => ok (ControlFlow.done (back (put it none)))
    | some x => do
      let x ← x + 1#u8
      ok (ControlFlow.cont (it, fun it => back (put it (some x))))) (it, fun it => it)
  ok ((b r).val.map (·.val))
#guard is (next (list [3#u8, 0#u8, 9#u8])) (ok [4, 1, 10]) && is (next (list [])) (ok [])
-- the items of `(a..).step_by(s).take(n)`. After an item the library of Aeneas skips to the next one at once, Rust when it is asked for it: the model can
-- fail one item early, never late
def steps (a : Std.U16) (s n : Std.Usize) : Result (List ℕ) := do
  let inst : core.iter.traits.iterator.Iterator (core.ops.range.RangeFrom Std.U16) Std.U16 :=
    { next := core.ops.range.RangeFrom.Insts.CoreIterTraitsIteratorIterator.next core.iter.range.StepU16 }
  let it ← core.iter.traits.iterator.Iterator.step_by.trait_default inst { start := a } s
  let it ← core.iter.traits.iterator.Iterator.take.trait_default (core.iter.traits.iterator.IteratorStepBy inst) it n
  loop (fun (it, l) => do
    let (o, it) ← core.iter.adapters.take.IteratorTake.next (core.iter.traits.iterator.IteratorStepBy inst) it
    match o with
    | none => ok (ControlFlow.done l)
    | some x => ok (ControlFlow.cont (it, l ++ [x.val]))) (it, [])
#guard is (steps 0#u16 7#usize 3#usize) (ok [0, 7, 14]) && is (steps 5#u16 1#usize 0#usize) (ok [])
#guard is (steps 0#u16 0#usize 3#usize) (fail .panic) && is (steps 65535#u16 1#usize 1#usize) (fail .integerOverflow)
