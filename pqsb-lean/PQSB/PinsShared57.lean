/-
Practical Quantum Safe Bitcoin: Lean 4 formalization.

PQSB-segwit inside a two-path collateral script whose two pinned locks share one verifier (the
bivium-pqsb prototype). Each branch pushes its party's ordinary key to the alt stack and its own
commitments; one copy of the lock's code follows the `ENDIF` and ends `OP_FROMALTSTACK
OP_CHECKSIG`. The frame (`DROP IF SHA256 EQUALVERIFY TOALTSTACK ELSE CLTV DROP TOALTSTACK ENDIF`)
and the `OP_FROMALTSTACK` count 11 operations, so a lock with nine positions and four pins keeps
57 commitments instead of 79.

The statements are those of `PinsParams.lean` and `PinsResources.lean` for the 80-bit lengths
`(56, 59, …, 59)`, evaluated for `N = 57`. The forgery target is the same theorem as at `N = 79`:
the bound depends on the lengths and the arrangements, not on `N`. That the shared script accepts,
in each branch, exactly the relation of a stand-alone lock is an argument about Script that is
not formalized here, as for the stand-alone scripts.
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

/-- Operations the shared layout adds to a stand-alone lock: ten in the frame, one
`OP_FROMALTSTACK`. -/
def sharedFrameOps : ℕ := 11

/-- **`N = 57` is the largest list** for nine positions and four pins in the shared layout, and the
script then uses exactly the 201-operation allowance; at the stand-alone lock's `N = 79` it would
need 212. A spend still has `9·5 + 4 + 1 = 50` witness items for the lock and `4·9 + 1 = 37`
signature checks. -/
theorem shared57_resources (N : ℕ) (hN : 13 ≤ N) :
    (pinOps N 9 4 + sharedFrameOps ≤ 201 ↔ N ≤ 57) ∧ pinOps 57 9 4 + sharedFrameOps = 201
    ∧ pinOps 79 9 4 + sharedFrameOps = 212 ∧ 9 * 5 + 4 + 1 = 50 ∧ 4 * 9 + 1 = 37 := by
  unfold pinOps sharedFrameOps
  omega

/-! ### The count `W` and the arrangements -/

/-- `N = 57`, `h = 9`, `p = 4` gives `W = 56·53·50·47·49·48·47·46·45 = 1596016142784000`. -/
theorem pinWays_shared57 :
    pinWays 57 9 4 = 56 * 53 * 50 * 47 * 49 * 48 * 47 * 46 * 45
    ∧ pinWays 57 9 4 = 1596016142784000 := by
  simp [pinWays, pinChoices, prod_range_succ]

/-- **`W` for the shared lock.** Of the sequences of nine gate entries from the pool of 57
commitments, with the first four positions pinned, exactly `1596016142784000` have every pick and
every pin valid. -/
theorem card_picks_shared57 :
    (univ.filter fun es : Fin 9 → Fin 57 => (picks 57 4 (List.ofFn es)).isSome).card
      = 1596016142784000 := by
  rw [card_picks_isSome]
  exact pinWays_shared57.2

/-- `W ≈ 2^50.50`: `2^50.50 < W < 2^50.51`, against `2^55.33` for the stand-alone lock. -/
theorem pinWays_shared57_log :
    2 ^ 5050 < pinWays 57 9 4 ^ 100 ∧ pinWays 57 9 4 ^ 100 < 2 ^ 5051 := by
  rw [pinWays_shared57.2]
  decide +kernel

/-- A released signature of the shared lock has at least `5! = 120` arrangements, and their number
is a multiple of `120`, as for the stand-alone lock. -/
theorem arrangementCount_shared57 {es : Fin 9 → Fin 57} {tags : List (Fin 57)}
    (hes : picks 57 4 (List.ofFn es) = some tags) :
    120 ≤ arrangementCount 57 4 9 (univ.image es) tags.toFinset
    ∧ 120 ∣ arrangementCount 57 4 9 (univ.image es) tags.toFinset :=
  ⟨factorial_le_arrangementCount (by norm_num) hes,
    factorial_dvd_arrangementCount (by norm_num) _ _ (card_gates_of_picks hes)
      (disjoint_of_picks hes)⟩

/-! ### The forgery target -/

section Model

variable [Fact secpQ.Prime] {E : Type*} [AddCommGroup E] [Module (ZMod secpQ) E]

open scoped Classical in
/-- **The forgery target of the shared lock at the 80-bit lengths** is that of the stand-alone
lock: for any disclosure leaving at most 120 arrangements of 57 commitments, the probability `α`
that some arrangement of the disclosed secrets satisfies the relaxed predicate at all nine
positions is below `2^(-80.093)`. The proof is the stand-alone one with `N = 57`. -/
theorem shared57_forgery_80 (C : CurveData secpQ E) (hr : C.r.val = secpR)
    (hc : C.c = secpP - secpQ) (s : Fin 57 → ZMod secpQ)
    (y0 y1 : Fin 9 → Fin 256 → ZMod secpQ) (G Tg : Finset (Fin 57))
    (hA : arrangementCount 57 4 9 G Tg ≤ 120) :
    (((univ.filter fun z : Fin (9 + 1) → ZMod secpQ =>
        ∃ f : Fin 9 → Fin 57, IsArrangement 57 4 G Tg f ∧
          ∀ i, RelaxedAccepts C (segwitD80 i) (s (f i)) (y0 i) (y1 i)
            (z i.succ) (z i.castSucc)).card : ℚ)
        / (secpQ : ℚ) ^ 10) ^ 1000 * 2 ^ 80093 < 1 :=
  pinned_forgery_lt C hr hc segwitD80 (by decide) s y0 y1 G Tg 120 hA 10 rfl 1000 80093
    segwit_target_80.1

end Model

/-! ### The nonce count -/

set_option maxRecDepth 100000 in
/-- **The nonce count without the signer's filter** at the 80-bit lengths:
`1 / (W ∏ a_i) ≈ 2^36.547`, certified as `2^36.547 < 1 / (W ∏ a_i) < 2^36.548`, against
`2^31.717` for the stand-alone lock (`segwit_nonce_other`): `2^4.83` more signing work. -/
theorem shared57_nonce_80 :
    pinThetaNum 57 4 segwitD80 ^ 1000 * 2 ^ 36547 < (secpQ ^ 9) ^ 1000
    ∧ (secpQ ^ 9) ^ 1000 < pinThetaNum 57 4 segwitD80 ^ 1000 * 2 ^ 36548 := by decide +kernel

end PQSB
