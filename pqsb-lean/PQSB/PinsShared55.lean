/-
Practical Quantum Safe Bitcoin: Lean 4 formalization.

The shared two-lock layout of `PinsShared57.lean` with one more operation: in the bivium-pqsb
deployment with a coin lender, the default branch also requires the coin lender's ECDSA signature
(`<key> OP_CHECKSIGVERIFY`) before the lender's lock. The frame, the `OP_FROMALTSTACK` and that
check count 12 operations, so a lock with nine positions and four pins keeps 55 commitments.

The statements are those of `PinsShared57.lean` evaluated for `N = 55`. The forgery target is again
the stand-alone theorem: it depends on the lengths and the arrangements, not on `N`. The coin
lender's signature is required in addition to the lender's PQSB signature, so it does not weaken
the bound; that is an argument about Script, not formalized here.
-/
module

public import PQSB.PinsParams
public import PQSB.PinsResources

@[expose] public section

set_option exponentiation.threshold 600

-- Primality of the secp256k1 group order is a hypothesis of the model, as in `Params.lean`.
set_option linter.concreteInstances false

namespace PQSB

open Finset

/-! ### The operation budget -/

/-- Operations the shared layout with a coin lender adds to a stand-alone lock: ten in the frame,
one `OP_FROMALTSTACK`, one `OP_CHECKSIGVERIFY`. -/
def sharedLpFrameOps : ℕ := 12

/-- **`N = 55` is the largest list** for nine positions and four pins in the shared layout with a
coin lender, and the script then uses exactly the 201-operation allowance. -/
theorem shared55_resources (N : ℕ) (hN : 13 ≤ N) :
    (pinOps N 9 4 + sharedLpFrameOps ≤ 201 ↔ N ≤ 55) ∧ pinOps 55 9 4 + sharedLpFrameOps = 201 := by
  unfold pinOps sharedLpFrameOps
  omega

/-! ### The count `W` and the arrangements -/

/-- `N = 55`, `h = 9`, `p = 4` gives `W = 54·51·48·45·47·46·45·44·43 = 1094982107155200`. -/
theorem pinWays_shared55 :
    pinWays 55 9 4 = 54 * 51 * 48 * 45 * 47 * 46 * 45 * 44 * 43
    ∧ pinWays 55 9 4 = 1094982107155200 := by
  simp [pinWays, pinChoices, prod_range_succ]

/-- **`W` for the shared lock with a coin lender.** -/
theorem card_picks_shared55 :
    (univ.filter fun es : Fin 9 → Fin 55 => (picks 55 4 (List.ofFn es)).isSome).card
      = 1094982107155200 := by
  rw [card_picks_isSome]
  exact pinWays_shared55.2

/-- `W ≈ 2^49.96`: `2^49.95 < W < 2^49.96`. -/
theorem pinWays_shared55_log :
    2 ^ 4995 < pinWays 55 9 4 ^ 100 ∧ pinWays 55 9 4 ^ 100 < 2 ^ 4996 := by
  rw [pinWays_shared55.2]
  decide +kernel

/-- A released signature has at least `5! = 120` arrangements, a multiple of `120`. -/
theorem arrangementCount_shared55 {es : Fin 9 → Fin 55} {tags : List (Fin 55)}
    (hes : picks 55 4 (List.ofFn es) = some tags) :
    120 ≤ arrangementCount 55 4 9 (univ.image es) tags.toFinset
    ∧ 120 ∣ arrangementCount 55 4 9 (univ.image es) tags.toFinset :=
  ⟨factorial_le_arrangementCount (by norm_num) hes,
    factorial_dvd_arrangementCount (by norm_num) _ _ (card_gates_of_picks hes)
      (disjoint_of_picks hes)⟩

/-! ### The forgery target -/

section Model

variable [Fact secpQ.Prime] {E : Type*} [AddCommGroup E] [Module (ZMod secpQ) E]

open scoped Classical in
/-- **The forgery target with a coin lender at the 80-bit lengths** is that of the stand-alone
lock: below `2^(-80.093)`. The proof is the stand-alone one with `N = 55`. -/
theorem shared55_forgery_80 (C : CurveData secpQ E) (hr : C.r.val = secpR)
    (hc : C.c = secpP - secpQ) (s : Fin 55 → ZMod secpQ)
    (y0 y1 : Fin 9 → Fin 256 → ZMod secpQ) (G Tg : Finset (Fin 55))
    (hA : arrangementCount 55 4 9 G Tg ≤ 120) :
    (((univ.filter fun z : Fin (9 + 1) → ZMod secpQ =>
        ∃ f : Fin 9 → Fin 55, IsArrangement 55 4 G Tg f ∧
          ∀ i, RelaxedAccepts C (segwitD80 i) (s (f i)) (y0 i) (y1 i)
            (z i.succ) (z i.castSucc)).card : ℚ)
        / (secpQ : ℚ) ^ 10) ^ 1000 * 2 ^ 80093 < 1 :=
  pinned_forgery_lt C hr hc segwitD80 (by decide) s y0 y1 G Tg 120 hA 10 rfl 1000 80093
    segwit_target_80.1

end Model

/-! ### The nonce count -/

set_option maxRecDepth 100000 in
/-- **The nonce count without the signer's filter** at the 80-bit lengths: `2^37.090 <
1 / (W ∏ a_i) < 2^37.091`, against `2^36.547` at `N = 57`. -/
theorem shared55_nonce_80 :
    pinThetaNum 55 4 segwitD80 ^ 1000 * 2 ^ 37090 < (secpQ ^ 9) ^ 1000
    ∧ (secpQ ^ 9) ^ 1000 < pinThetaNum 55 4 segwitD80 ^ 1000 * 2 ^ 37091 := by decide +kernel

end PQSB
