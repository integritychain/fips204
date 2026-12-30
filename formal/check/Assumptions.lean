/- What the claim assumes can be met: assumptions that contradict each other would make it true and empty. -/
import Fips204.Claim
open Aeneas Aeneas.Std Result
namespace fips204
variable {H G : List ℕ → ℕ → ℕ}

-- the crate's rule for OIDs and digests refuses no approved function
example : ∀ f ∈ Spec.preHash, ∀ digest : List ℕ, digest.length = f.2 → Spec.PreHashOk f.1 digest := by
  intro f hf
  have h : (3 ≤ f.1.length ∧ f.1.getD 0 0 = 0x06 ∧ f.1.getD 1 0 < 0x80 ∧ f.1.getD 1 0 = f.1.length - 2) ∧ f.2 ≤ 1024 ∧
      Spec.preHash.lookup f.1 = some f.2 := by revert f; decide +kernel
  exact fun digest hd => ⟨h.1, by omega, by rw [h.2.2]; exact hd⟩

-- the claim assumes nothing but `IsShake` and `IsShakeWiped`, and these say no more than `Streams` and `Blocks`
example := (Iff.rfl : Claim ↔ Constants ∧ ∀ H G, IsShake H G → IsShakeWiped H → ModuleCorrect _ H G _ ∧ ModuleCorrect _ H G _ ∧ ModuleCorrect _ H G _)
example := (Iff.rfl : IsShake H G ↔ Streams _ _ _ _ _ H G)
example := (Iff.rfl : IsShakeWiped H ↔ ∃ Abs At, Blocks H _ _ _ _ _ _ _ _ Abs At)

/-- `o`, filled with the bytes f 0, f 1, … -/
noncomputable def fill (o : Slice Std.U8) (f : ℕ → ℕ) : Slice Std.U8 :=
  Slice.from ((List.range o.val.length).map fun i => ⟨BitVec.ofNat 8 (f i)⟩) (by simp)
theorem fill_bytes (o : Slice Std.U8) {f : ℕ → ℕ} (hf : ∀ i, f i < 256) : bytes (fill o f).val = (List.range o.val.length).map f := by
  simp only [bytes, fill, Slice.from_val, List.map_map]
  exact List.map_congr_left fun i _ => (BitVec.toNat_ofNat ..).trans (Nat.mod_eq_of_lt (hf i))

/-- a reader that keeps the message and a position -/
noncomputable def next (S : List ℕ → ℕ → ℕ) (x : List ℕ × ℕ) (o : Slice Std.U8) : (List ℕ × ℕ) × Slice Std.U8 :=
  ((x.1, x.2 + o.val.length), fill o fun i => S x.1 (x.2 + i))

example (hH : ∀ m i, H m i < 256) (hG : ∀ m i, G m i < 256) : Streams (fun p => ok (join p, 0)) (fun v w => ok (join v ++ join w, 0))
    (fun x o => ok (next H x o)) (fun p => ok (join p, 0)) (fun x o => ok (next G x o)) H G := by
  have reads {S : List ℕ → ℕ → ℕ} (hS : ∀ m i, S m i < 256) : Reads (fun x o => ok (next S x o)) S fun x m n => x = (m, n) := by
    rintro x m n o rfl; exact (WP.spec_ok _).mpr ⟨rfl, fill_bytes o fun _ => hS _ _⟩
  exact ⟨⟨_, fun _ => (WP.spec_ok _).mpr rfl, fun _ _ => (WP.spec_ok _).mpr rfl, reads hH⟩, _, fun _ => (WP.spec_ok _).mpr rfl, reads hG⟩

/-- the core keeps the message, the buffer nothing; a block is its bytes -/
example (hH : ∀ m i, H m i < 256) (block : Slice Std.U8) (hb : block.val.length = 136) :
    Blocks H (ok []) (ok ()) (fun _ s c => ok ((), c ++ bytes s.val)) (fun c _ => ok ((c, 0), c, ()))
      (fun x => ok ((next H x block).2, (next H x block).1)) (fun b => ok b) (fun b => ok (block, fun _ => b)) (fun b => ok (b, fun s => s))
      (fun c _ m => c = m) fun x m n => x = (m, n) where
  start := ⟨_, _, rfl, rfl, rfl⟩
  absorb := by rintro c b m s rfl; exact (WP.spec_ok _).mpr rfl
  finish := by rintro c b m rfl; exact (WP.spec_ok _).mpr rfl
  next := by rintro x m n rfl; exact (WP.spec_ok _).mpr ⟨by simp [fips204.next, hb], _, rfl, hb ▸ fill_bytes block fun _ => hH _ _⟩
  pad _ := (WP.spec_ok _).mpr trivial
  write _ := (WP.spec_ok _).mpr trivial
end fips204
