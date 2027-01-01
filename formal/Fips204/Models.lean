module
public import Aeneas
public import Fips204.Rust.Types
/-!
# Library functions: what is assumed about them

Written by hand, and trusted. `FunsExternal.lean` lists the functions that have no model: nothing is known about them.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow fips204
set_option linter.dupNamespace false
set_option linter.unusedVariables false

/-! ## Numbers -/

def core.hint.black_box {T : Type _} (x : T) : Result T := ok x

def I32.Insts.CoreConvertFromU8.from (x : Std.U8) : Result Std.I32 := ok (UScalar.hcast .I32 x)

def U16.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from (x : Std.Usize) :
  Result (core.result.Result Std.U16 core.num.error.TryFromIntError) :=
  if x.val < 65536 then ok (.Ok (UScalar.cast .U16 x)) else ok (.Err ())

def I32.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from (x : Std.Usize) :
  Result (core.result.Result Std.I32 core.num.error.TryFromIntError) :=
  if x.val ≤ 2147483647 then ok (.Ok (UScalar.hcast .I32 x)) else ok (.Err ())

def Usize.Insts.CoreConvertTryFromI32TryFromIntError.try_from (x : Std.I32) :
  Result (core.result.Result Std.Usize core.num.error.TryFromIntError) :=
  if 0 ≤ x.val then ok (.Ok (IScalar.hcast .Usize x)) else ok (.Err ())

def core.num.I32.wrapping_neg (x : Std.I32) : Result Std.I32 := ok (core.num.I32.wrapping_sub 0#i32 x)

def core.num.I32.abs (x : Std.I32) : Result Std.I32 := if x.val < 0 then -. x else ok x

def core.num.I32.ilog2 (x : Std.I32) : Result Std.U32 :=
  if x.val ≤ 0 then fail .panic else ok ⟨BitVec.ofNat _ (Nat.log2 x.val.toNat)⟩

def core.num.U8.reverse_bits (x : Std.U8) : Result Std.U8 := ok ⟨x.bv.reverse⟩

/-- the bytes of a `usize`: 8, or 4 on a 32-bit target -/
def usizeBytes : Std.Usize := ⟨BitVec.ofNat _ (System.Platform.numBits / 8)⟩
def core.num.Usize.to_le_bytes (x : Std.Usize) : Array Std.U8 usizeBytes :=
  Array.make usizeBytes ((List.range usizeBytes.val).map fun i => ⟨BitVec.ofNat _ (x.val / 256^i)⟩)

/-! ## `Option`, `Result` and arrays -/

def core.bool.Bool.then_some {T : Type _} (b : Bool) (x : T) : Result (Option T) := ok (if b then some x else none)

def core.result.Result.is_err {T : Type _} {E : Type _} (r : core.result.Result T E) : Result Bool :=
  match r with
  | .Ok _ => ok false
  | .Err _ => ok true

def core.array.from_ref {T : Type _} (x : T) : Result (Array T 1#usize) := ok (Array.make 1#usize [x])

def core.array.from_mut {T : Type _} (x : T) : Result (Array T 1#usize × (Array T 1#usize → T)) :=
  ok (Array.make 1#usize [x], fun a => a.val.getD 0 x)

/-- a slice is its own `as_ref`, and a borrow has that of what it borrows -/
def Slice.Insts.CoreConvertAsRefSlice.as_ref {T : Type _} (s : Slice T) : Result (Slice T) := ok s

def Shared0T.Insts.CoreConvertAsRef.as_ref {T : Type _} {U : Type _} (inst : core.convert.AsRef T U) (x : T) : Result U := inst.as_ref x

/-! ## Iterators -/

/-- `for x in s`, for `s: &mut [T]`: `s.iter_mut()` -/
def MutASlice.Insts.CoreIterTraitsCollectIntoIteratorMutATIterMut.into_iter {T : Type _} (s : Slice T) :
  Result (core.slice.iter.IterMut T × (core.slice.iter.IterMut T → Slice T)) := core.slice.Slice.iter_mut s

/-- `(start..).next()`, with a check for overflow -/
def core.ops.range.RangeFrom.Insts.CoreIterTraitsIteratorIterator.next {A : Type _} (inst : core.iter.range.Step A)
  (r : core.ops.range.RangeFrom A) : Result (Option A × core.ops.range.RangeFrom A) := do
  let s ← inst.forward_checked r.start 1#usize
  match s with
  | some s => ok (some r.start, { start := s })
  | none => fail .integerOverflow

def Array.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter {T : Type _} {N : Std.Usize} (a : Array T N) :
  Result (core.array.iter.IntoIter T N) := ok { array := a, i := 0 }

def core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next {T : Type _} {N : Std.Usize}
  (it : core.array.iter.IntoIter T N) : Result (Option T × core.array.iter.IntoIter T N) :=
  match it.array.val[it.i]? with
  | some x => ok (some x, { it with i := it.i + 1 })
  | none => ok (none, it)

def core.iter.traits.iterator.Iterator.chain.default
  {Self : Type _} {U : Type _} {Clause0_Item : Type _} {Clause1_IntoIter : Type _}
  (_ : core.iter.traits.iterator.Iterator Self Clause0_Item)
  (inst : core.iter.traits.collect.IntoIterator U Clause0_Item Clause1_IntoIter)
  (a : Self) (b : U) : Result (core.iter.adapters.chain.Chain Self Clause1_IntoIter) := do
  let b ← inst.into_iter b
  ok { a := some a, b := some b }

/-- `and_then_or_clear(&mut self.a, Iterator::next).or_else(|| self.b.as_mut()?.next())` -/
def core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next
  {A : Type _} {B : Type _} {Clause0_Item : Type _}
  (InstA : core.iter.traits.iterator.Iterator A Clause0_Item)
  (InstB : core.iter.traits.iterator.Iterator B Clause0_Item)
  (it : core.iter.adapters.chain.Chain A B) :
  Result (Option Clause0_Item × core.iter.adapters.chain.Chain A B) := do
  let (o, a) ← match it.a with
    | none => ok (none, none)
    | some a => do
      let (o, a) ← InstA.next a
      ok (o, if o.isSome then some a else none)
  match o with
  | some x => ok (some x, { it with a := a })
  | none => match it.b with
    | none => ok (none, { a := a, b := none })
    | some b => do
      let (o, b) ← InstB.next b
      ok (o, { a := a, b := some b })

/-- the methods that use up an iterator: `while let Some(x) = it.next() { step }`. `step` gives the next state, or the
    result; `last` makes the result from the state when the iterator has ended. -/
def core.iter.consume {I : Type _} {X : Type _} {S : Type _} {R : Type _} (next : I → Result (Option X × I))
  (step : S → X → Result (ControlFlow S R)) (last : S → R) (s : S) (it : I) : Result (R × I) :=
  loop (fun (s, it) => do
    let (o, it) ← next it
    match o with
    | none => ok (done (last s, it))
    | some x => do
      let c ← step s x
      match c with
      | cont s => ok (cont (s, it))
      | done r => ok (done (r, it))) (s, it)

/-- `slice.iter().fold(init, f)` -/
def core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.fold
  {T : Type _} {B : Type _} {F : Type _} (inst : core.ops.function.FnMut F (B × T) B)
  (it : core.slice.iter.Iter T) (init : B) (f : F) : Result B := do
  let ((acc, _), _) ← core.iter.consume core.slice.iter.IteratorSliceIter.next (fun (acc, f) x => do
    let s ← inst.call_mut f (acc, x)
    ok (cont s)) (fun s => s) (init, f) it
  ok acc

/-- `sum()` of `&i32`: from 0, with a check for overflow -/
def I32.Insts.CoreIterTraitsAccumSumSharedAI32.sum
  {I : Type _} (InstI : core.iter.traits.iterator.Iterator I Std.I32) (it : I) : Result Std.I32 := do
  let (s, _) ← core.iter.consume InstI.next (fun (s : Std.I32) x => do
    let s ← s + x
    ok (cont s)) (fun s => s) 0#i32 it
  ok s

/-- `self.sum()` is `S::sum(self)` -/
def core.iter.traits.iterator.Iterator.sum.default
  {Self : Type _} {S : Type _} {Clause0_Item : Type _} (IteratorInst : core.iter.traits.iterator.Iterator Self Clause0_Item)
  (accumSumInst : core.iter.traits.accum.Sum S Clause0_Item) (it : Self) : Result S := accumSumInst.sum IteratorInst it

/-- `slice.iter().find_map(f)`: the first result of `f` that is not `None` -/
def core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.find_map
  {T : Type _} {B : Type _} {F : Type _} (inst : core.ops.function.FnMut F T (Option B))
  (it : core.slice.iter.Iter T) (f : F) : Result (Option B × core.slice.iter.Iter T) :=
  core.iter.consume core.slice.iter.IteratorSliceIter.next (fun f x => do
    let (o, f) ← inst.call_mut f x
    match o with
    | none => ok (cont f)
    | some y => ok (done (some y))) (fun _ => none) f it

/-! ## Iterators that write

The library's `Iterator` has no way to write back through an adapter, so `iter_mut().enumerate()` and
`chunks_mut(n).enumerate().take(k)` get models of their own; `port.py` puts them in. The last component of each `next`
writes the new value of the entry back, as `IterMut::next` in the Aeneas library does. -/

def core.slice.iter.IterMut.enumerate {T : Type _} (it : core.slice.iter.IterMut T) :
  Result (core.iter.adapters.enumerate.Enumerate (core.slice.iter.IterMut T) ×
    (core.iter.adapters.enumerate.Enumerate (core.slice.iter.IterMut T) → core.slice.iter.IterMut T)) :=
  ok ({ iter := it, count := 0#usize }, fun e => e.iter)

/-- `Enumerate::next`: `let a = self.iter.next()?; let i = self.count; self.count += 1; Some((i, a))` -/
def core.slice.iter.IterMut.enumerate_next {T : Type _}
  (e : core.iter.adapters.enumerate.Enumerate (core.slice.iter.IterMut T)) :
  Result (Option (Std.Usize × T) × core.iter.adapters.enumerate.Enumerate (core.slice.iter.IterMut T) ×
    (core.iter.adapters.enumerate.Enumerate (core.slice.iter.IterMut T) → Option (Std.Usize × T) →
      core.iter.adapters.enumerate.Enumerate (core.slice.iter.IterMut T))) := do
  let (o, it, back) ← core.slice.iter.IteratorIterMut.next e.iter
  let put := fun (e' : core.iter.adapters.enumerate.Enumerate (core.slice.iter.IterMut T)) (o' : Option (Std.Usize × T)) =>
    { e' with iter := back e'.iter (o'.map Prod.snd) }
  match o with
  | none => ok (none, { e with iter := it }, put)
  | some x => do
    let count ← e.count + 1#usize
    ok (some (e.count, x), { iter := it, count := count }, put)

def core.slice.Slice.chunks_mut {T : Type _} (s : Slice T) (n : Std.Usize) :
  Result (core.slice.iter.ChunksMut T × (core.slice.iter.ChunksMut T → Slice T)) :=
  if n.val = 0 then fail .panic else ok ({ slice := s, size := n, pos := 0#usize }, fun it => it.slice)

/-- the next `size` entries, or as many as are left -/
def core.slice.iter.ChunksMut.Insts.CoreIterTraitsIteratorIteratorMutASlice.next
  {T : Type _} (it : core.slice.iter.ChunksMut T) :
  Result (Option (Slice T) × core.slice.iter.ChunksMut T ×
    (core.slice.iter.ChunksMut T → Option (Slice T) → core.slice.iter.ChunksMut T)) :=
  if it.pos.val = it.slice.val.length then ok (none, it, fun it' _ => it')
  else do
    let left ← it.slice.len - it.pos
    let e ← it.pos + (if left < it.size then left else it.size)
    let (chunk, put) ← core.slice.index.SliceIndexRangeUsizeSlice.index_mut { start := it.pos, «end» := e } it.slice
    ok (some chunk, { it with pos := e }, fun it' o => match o with
      | none => it'
      | some c => { it' with slice := it'.slice.setSlice! it.pos.val c.val })

abbrev Chunks (T : Type _) := core.iter.adapters.take.Take (core.iter.adapters.enumerate.Enumerate (core.slice.iter.ChunksMut T))

def core.slice.iter.ChunksMut.enumerate {T : Type _} (it : core.slice.iter.ChunksMut T) :
  Result (core.iter.adapters.enumerate.Enumerate (core.slice.iter.ChunksMut T) ×
    (core.iter.adapters.enumerate.Enumerate (core.slice.iter.ChunksMut T) → core.slice.iter.ChunksMut T)) :=
  ok ({ iter := it, count := 0#usize }, fun e => e.iter)

def core.slice.iter.ChunksMut.take {T : Type _} (e : core.iter.adapters.enumerate.Enumerate (core.slice.iter.ChunksMut T))
  (k : Std.Usize) : Result (Chunks T × (Chunks T → core.iter.adapters.enumerate.Enumerate (core.slice.iter.ChunksMut T))) :=
  ok ({ iter := e, n := k }, fun t => t.iter)

/-- `Take::next`: `if self.n != 0 { self.n -= 1; self.iter.next() } else { None }`, with `Enumerate::next` as above -/
def core.slice.iter.ChunksMut.take_next {T : Type _} (t : Chunks T) :
  Result (Option (Std.Usize × Slice T) × Chunks T × (Chunks T → Option (Std.Usize × Slice T) → Chunks T)) :=
  if t.n.val = 0 then ok (none, t, fun t' _ => t')
  else do
    let n ← t.n - 1#usize
    let (o, it, back) ← core.slice.iter.ChunksMut.Insts.CoreIterTraitsIteratorIteratorMutASlice.next t.iter.iter
    let put := fun (t' : Chunks T) (o' : Option (Std.Usize × Slice T)) =>
      { t' with iter := { t'.iter with iter := back t'.iter.iter (o'.map Prod.snd) } }
    match o with
    | none => ok (none, { iter := { t.iter with iter := it }, n := n }, put)
    | some x => do
      let count ← t.iter.count + 1#usize
      ok (some (t.iter.count, x), { iter := { iter := it, count := count }, n := n }, put)

/-! ## `zeroize` -/

/-- for a type whose default value is 0 -/
def zeroize.Zeroize.Blanket.zeroize {Z : Type _} (inst : zeroize.DefaultIsZeroes Z) (_ : Z) : Result Z :=
  inst.coredefaultDefaultInst.default

/-- for an array: every entry is zeroized -/
def Array.Insts.ZeroizeZeroize.zeroize
  {Z : Type _} {N : Std.Usize} (ZeroizeInst : zeroize.Zeroize Z) (a : Array Z N) : Result (Array Z N) := do
  let l ← a.val.mapM ZeroizeInst.zeroize
  if h : l.length = N.val then ok (Array.from l h) else fail .panic

/-- for a slice: every entry becomes the default value, 0 -/
def Slice.Insts.ZeroizeZeroize.zeroize {Z : Type _} (inst : zeroize.DefaultIsZeroes Z) (s : Slice Z) : Result (Slice Z) := do
  let z ← inst.coredefaultDefaultInst.default
  ok (Slice.from (List.replicate s.val.length z) (by simp))

def zeroize.Zeroizing.new {Z : Type _} (_ : zeroize.Zeroize Z) (z : Z) : Result (zeroize.Zeroizing Z) := ok z

def zeroize.Zeroizing.Insts.CoreOpsDerefDeref.deref {Z : Type _} (_ : zeroize.Zeroize Z) (z : zeroize.Zeroizing Z) :
  Result Z := ok z

def zeroize.Zeroizing.Insts.CoreOpsDerefDerefMut.deref_mut {Z : Type _} (_ : zeroize.Zeroize Z) (z : zeroize.Zeroizing Z) :
  Result (Z × (Z → zeroize.Zeroizing Z)) := ok (z, fun z => z)

/-! ## Hashing -/

/-- `buffer.digest_blocks(r, |blocks| core.update_blocks(blocks))`: the new buffer and core. `port.py` puts this in; what
    it does is assumed in `IsShakeWiped`. -/
axiom block_buffer.BlockBuffer.digest_blocks_core {B : Type} : B → Slice Std.U8 → sha3.Shake256Core →
  Result (B × sha3.Shake256Core)
