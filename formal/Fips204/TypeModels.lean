module
public import Aeneas
/-!
# Library types: what is assumed about them

Written by hand, and trusted. Together with `Models.lean` this is everything that the proof assumes about Rust's library,
apart from what the Aeneas library already has.
-/
@[expose] public section
open Aeneas Aeneas.Std
set_option linter.dupNamespace false

/-- iteration over an array by value: what `into_iter` was called on, and how many entries `next` has returned -/
structure core.array.iter.IntoIter (T : Type _) (N : Std.Usize) where
  array : Std.Array T N
  i : Nat

/-- `a.chain(b)`; a part that has ended is dropped -/
structure core.iter.adapters.chain.Chain (A : Type _) (B : Type _) where
  a : Option A
  b : Option B

/-- `slice.chunks_mut(size)`, with the position of the next chunk -/
structure core.slice.iter.ChunksMut (T : Type _) where
  slice : Slice T
  size : Std.Usize
  pos : Std.Usize

/-- a plain wrapper: wiping on drop is not modelled -/
@[reducible] def zeroize.Zeroizing (Z : Type _) : Type _ := Z
