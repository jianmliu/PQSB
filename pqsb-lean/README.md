# Practical Quantum Safe Bitcoin: Lean 4 formalization

Formal statements and machine-checked proofs for the counting and the algebra behind the
constructions of *Practical Quantum Safe Bitcoin. Introspection Signatures: Hash-Based One-Time
Signatures for Bitcoin Script* (`introspection-pqsb.tex`). Section, theorem, lemma and proposition
numbers in this file and in the docstrings refer to that paper.

This development does not prove the paper's Theorem 1, the security of one round of the
introspection signature of Construction 1. The companion development `introspection-lean` proves
Theorem 1, as `Introspection.theorem_five`.

- Lean 4.36.0 with Mathlib v4.36.0.
- 21 Lean files under `PQSB/`, 7,146 lines, 367 theorems, counted by lines that begin with `theorem` (recounted 2026-12-09).
- No `sorry`, no `native_decide`, no added axioms. Every declaration depends on at most the three
  standard axioms `propext`, `Classical.choice` and `Quot.sound`. This was checked over every
  declaration of this project in the `PQSB` namespace with `Lean.collectAxioms`.
- Each compiled module was replayed through the standalone kernel checker `leanchecker`, one
  module at a time.

## Names and notation

The paper has two constructions.

- **PQSB-legacy** (Section 7). Its results carry the prefix `legacy`.
- **PQSB-segwit** (Section 6). In the paper this is a lock with pins: 79 commitments and nine
  positions, of which the first four are pinned. Its results carry the prefix `segwit` and are in
  the files `Pins*.lean`. The results with the prefix `segwit_nopins` are about an earlier
  PQSB-segwit lock without pins: 90 commitments and ten positions, with an 80.195-bit forgery
  target, and a variant with 121 commitments and nine positions (`segwit_nopins_nine_*`). In that
  lock a forger may use the disclosed scalars in all `h!` orders. Its numbers are not in the paper.

The statements about the distance predicate, Lemma 1 and the chained-digest bound of Appendix B
do not depend on the lock. The chained-digest bound is proved with the factor `h!`.

The prose follows the paper's notation: `k` slots, security parameter `λ`, and the constant
`κ = 2⁻¹ mod q`. In the Lean statements `κ` appears as `2⁻¹`, and a difference
`d = (z₀ - z₁) / κ` as `2 * (z₀ - z₁)`. The number of slots is the variable `k`, or `n` in the
general formulas of `Work`.

## Build

```
lake exe cache get    # prebuilt Mathlib
lake build
```

`lake build` finishes without errors or warnings with Lean 4.36.0 and Mathlib at the commit pinned
in `lake-manifest.json`, which is the tag `v4.36.0`. That build used an already compiled Mathlib,
so `lake exe cache get` was not exercised. If lake objects to `lake-manifest.json`, delete it and
run `lake update`.

## What is proved

"Count" means the number of digests in a finite set. A probability over uniform independent
digests is that count divided by the size of the digest space.

The first column gives the place in the paper, by number and by name. The last rows are results
about the earlier lock without pins, which the paper does not contain.

| Paper | Result | Lean | File |
| --- | --- | --- | --- |
| Proposition 2 (Expected signing work), Section 4.5 (Cost) | `E[T_sign] = ∑ c_i / ∏_{j≥i} θ_j` | `expected_signing_work` | `Work` |
| Proposition 2, identical slots | `E[T_sign] = c_s ∑_{j=1}^k θ^-j` | `expected_signing_work_identical` | `Work` |
| Section 4.5, forgery work: the display after Proposition 2 | `E[T_forge] ≥ c_f ∑_{j=1}^k α^-j`, and `≥ c_f / α^k` | `forgery_work_lower_bound`, `forgery_work_ge` | `Work` |
| Section 4.5, "the signer's expected time is approximately `k c_s`" | `k c_s ≤ E[T_sign] ≤ k c_s / θ^k` for identical slots. The paper states the approximation only | `signing_work_bounds` | `Work` |
| Section 5.2.1 (The predicate for `h = 1`) | `dist_q(a, b) = |a - b|` for the representative in `{-(q-1)/2, …, (q-1)/2}` | `distq_eq_natAbs_valMinAbs` | `Distance` |
| Section 5.2.1 (The predicate for `h = 1`) | Acceptance set `(W_L - s) ∪ (W_L + s)` | `distPred_iff_mem_accSet` | `Distance` |
| Section 5.2.1 | `4L` accepted values, `p = 4L/q` | `card_accSet`, `card_pairs_diff_mem` | `Distance` |
| Section 5.2.1 | `α = p`, `θ = N p` | `card_accSet`, `card_exists_distPred` | `Distance` |
| Section 5.2.1 | The packing condition `4N(L+1) < q` is sufficient | `exists_separated` | `Packing` |
| Section 5.2.1, "The displayed parameters satisfy the sufficient packing condition" | `4N(L+1) < q` for the largest threshold `L_31` and `N = 90`, `N = 121`, the list sizes of the lock without pins | `packing_condition` | `Params` |
| Section 5.2.2 (The predicate for `h > 1`) | `θ = (N)_h p^h`, `α = h! p^h`, `θ/α = C(N,h)` | `theta_alpha`, `theta_alpha_of_packing` | `Counting`, `Packing` |
| Section 5.2.2 | `(z_0..z_h) ↦ (z_0, d_1..d_h)` is invertible | `diffs_bijective`, `card_dAt_mem` | `Counting` |
| Section 5.2.3 (An ECDSA relation for the distance predicate), "Correctness for the signer" | The signer's witness passes the four checks | `signer_correct` | `ECDSA` |
| Section 5.2.3, "ECDSA acceptance implies the distance predicate" | Acceptance implies `d + es = au` and the distance predicate | `distPred_of_ECV_fixed_r` | `ECDSA` |
| **Lemma 1** (Relaxed predicate), Section 5.2.4; proof in Appendix A (Soundness of the relaxed predicate) | `p_acc ≤ p + Δ_D` | `lemma1`, `lemma1_card`, `relaxed_imp`; with the secp256k1 constants, `lemma1_secp` | `Lemma1`, `Params` |
| Section 5.2.4 (The relaxed ECDSA predicate) | Honest signatures satisfy the relaxed predicate | `relaxed_of_distPred` | `Lemma1` |
| Section 5.2.4, `h` independent pairs | `α ≤ h! (p + Δ_D)^h` | `relaxed_alpha_independent` | `Alpha` |
| Section 5.2.4, "Reusing transaction hashes"; proof in Appendix B (Reusing hashes between neighboring positions) | Chained-digest bound `α ≤ h! ∏ p_ℓ + ∑_ℓ (h)_ℓ (∏_{j<ℓ} p_j) Δ_ℓ`, with the factor `h!` | `shared_bound`, `relaxed_alpha_shared`, `relaxed_alpha_shared'`; with the secp256k1 constants, `segwit_nopins_secp` | `Shared`, `Alpha`, `Params` |
| Section 5.2.4; Appendix A | `Len(r) = 21`; `r, q - r ≥ p_curve - q` | `derLen_secpR`, `secpR_ge` | `Params` |
| Appendix A.4 (Exact encoding counts and numerical bounds) | `n_a`, and `K_D`, `J_D` as double sums | `nLen_one`, `nLen_mid`, `nLen_top`, `KD_eq_double_sum`, `JD_eq_double_sum` | `DER` |
| Appendix A.4 | Table of `Δ_D`, `D = 55..59` | `Delta_55`, `Delta_56`, `Delta_57`, `Delta_58`, `Delta_59` | `Params` |
| Section 7.1 (The composed construction), "Search probabilities"; also Section 4.2, "Attempts" | `θ = 1 - (1 - θ_0)^m` | `card_exists_mem` | `Counting` |
| Section 7.1, "Signing work" | `c_s = τ_h θ/θ_0`, `E[T_sign] = (τ_h/θ_0) ∑_{j=0}^{k-1} θ^-j` | `subset_search_cost`, `composed_signing_work` | `Work` |
| Section 7.1, "Search probabilities" | Exhaustion `≤ k (1-θ_0)^m ≤ k e^(-m θ_0)` | `exhaustion_bound` | `Work` |
| Section 7.2.2 (Adversarial acceptance probability) | "All selections are fixed" | `scalar_selection_fixed`, `aux_selection_fixed` | `Legacy` |
| Section 7.2.2 | `α_i ≤ p_{D_i} + Δ_{D_i}`, no assignment factor | `relaxed_alpha_fixed` | `Alpha` |
| Section 7.2.2, the boxed bound; it is the last term of Theorem 2 for PQSB-legacy | The term `(Q+1) ∏ (p_{D_i} + Δ_{D_i})` | `legacy_search_bound` | `Legacy` |
| Section 7.2.3 (Honest signing work); Appendix E (Signing-time and cost projections) | `Q_0`, `Q_i`, and `p_D - p_{D-1}` | `legacy_trials`, `visited_trials`, `card_accSet_sdiff` | `Work`, `Distance` |
| Section 7.2.2 (Adversarial acceptance probability), Table 2, Appendix E | PQSB-legacy targets 124, 132, 140, and the plotted points 92 to 116 | `legacy_target_124`, `legacy_target_132`, `legacy_target_140`, `legacy_curve_targets` | `Params` |
| Appendix E | `p_56 - p_55 = (255/256) · 2^225 / q` | `honest_probability_56` | `Params` |
| Appendix E | Subset counts of PQSB-legacy at 124 and 140 bits | `subset_counts_124`, `subset_counts_140` | `Resources` |
| **Theorem 2** (One-time unforgeability in Script), last term; Appendix F (Proof of Theorem 2), Step 3 | Search bound `(Q+1) α` for an adaptive adversary | `Strategy.search_bound`, `Strategy.search_bound_output` | `Search` |
| Appendix D (PQSB-legacy implementation): D.1, D.2, D.4, and the layout invariant in the proof of Lemma 2 in D.3 | Operations `195 + t_1`, 57 stack items, script sizes, depth constants, boundary depth, scriptSig and spend sizes, commitments and stack peaks | `legacy_ops`, `legacy_stack_items`, `legacyBytes`, `legacy_script_sizes`, `legacy_depths`, `legacy_boundary`, `legacy_scriptsig`, `legacy_commitments` | `Resources` |
| Section 8.2 (Transaction fees) | Fees of 99, 22,996 and 4,129 satoshis | `fees`, conjuncts 1, 4 and 5 | `Resources` |
| Appendix C (PQSB-segwit implementation), "Resource counts" | Without pins the operation count `16h + ⌈(N-h)/2⌉ + 1` allows `N = 121` at `h = 9` | `segwit_nopins_max_commitments`, second part | `Resources` |
| Proposition 3 (Search simulators), case 1, Section 5.2.6 (Simulating the search) | One challenge per position: for any set of assignments that the signer releases, a successful real round has exactly the simulator's distribution (1-simulatable) | `SimOne.realProb_eq_simProb`, `SimOne.snd_bijOn`, `SimOne.card_successful` | `Simulate` |
| Proposition 3, case 2, Section 5.2.6 | Subset-dependent challenges: real `≤ Γ ·` simulated, with equality on outcomes the real slot can produce, `Γ = N(1-(1-x)^m)/(1-(1-Nx)^m)` and `1 ≤ Γ ≤ N` | `SimSubset.realProb_le`, `SimSubset.realProb_singleton`, `SimSubset.gammaLoss_bounds` | `Simulate` |
| Section 6.3 (Resources, signing and forging), "Signing"; Section 6.4 (Instantiation) | The pool rule; for every `N`, `h` and number of pins the number of ways to fill the positions is `∏ e_i`, which is `78·75·72·69·71·70·69·68·67 = 45407401354224000 ≈ 2^55.33` for 79 commitments, nine positions and four pins | `picks`, `card_picks_isSome`, `card_picks_segwit`, `pinWays_segwit_log` | `Pins`, `PinsParams` |
| Section 6.2 (Step 2: pins), "Arrangements" | The number of arrangements is `(h-p)!` times the number of ways to fill the pinned positions. For the lock it is at least 120 and a multiple of 120, and a disclosure with exactly 120 exists | `arrangementCount_eq`, `factorial_le_arrangementCount`, `arrangementCount_segwit`, `arrangementCount_segwitExample` | `Pins` |
| Appendix B, last paragraph; Section 6.3, "Forging" | Chained-digest bound with `μ` arrangements in place of `h!`: `α ≤ μ ∏ p_i + ∑_i (h)_i (∏_{j<i} p_j) Δ_i` | `shared_bound_assign`, `relaxed_alpha_arranged`, `relaxed_alpha_pinned`, `relaxed_alpha_arranged_prob`, `pinned_secp` | `PinsAlpha`, `PinsParams` |
| Section 6.4, Tables 1 and 2, Appendix E | For the lock with 79 commitments, nine positions and four pins: forgery target 88.093 bits, with terms `2^-88.0931` and `2^-110.4494`; 80.093 bits; the levels 64, 72 and 96. For a disclosure with at most 120 arrangements the forgery probability of one trial is below `2^-88.093` | `segwit_target_88`, `segwit_terms_88`, `segwit_bound_88`, `segwit_forgery_88`, `segwit_target_80`, `segwit_terms_80`, `segwit_forgery_80`, `segwit_targets_other` | `PinsParams` |
| Section 6.4 | Nonce count without the signer's filter, `1/(W ∏ a_i) ≈ 2^39.717` at the 88-bit lengths. The paper's `2^39.791` includes the estimated factor 0.95, which is not proved | `segwit_nonce_88`, `segwit_nonce_count_88`, `segwit_nonce_other` | `PinsParams` |
| Section 6.4, Table 1 (last row), Table 2 | The 91.42-bit lock, with 110 commitments, eight positions and four pins: `W = 109·106·103·100·102·101·100·99 = 12137418536760000 ≈ 2^53.43`; at least 24 arrangements, in multiples of 24; forgery target 91.415 bits, with terms `2^-91.4150` and `2^-118.3733`, for a disclosure with at most 24 arrangements; nonce count without the signer's filter `≈ 2^42.614` (the paper's `2^42.64` includes the estimated fraction `f`); 201 operations, 45 witness items, 33 signature checks. The script size of 2,629 bytes is not formalized | `pinWays_segwit91`, `card_picks_segwit91`, `pinWays_segwit91_log`, `arrangementCount_segwit91`, `segwit_target_91`, `segwit_terms_91`, `segwit_forgery_91`, `segwit_nonce_91`, `segwit91_resources` | `PinsLevel91` |
| Not in the paper: the bivium-pqsb collateral script, two pinned locks sharing one verifier | Nine positions, four pins, 80-bit lengths, `N = 57` (the frame and `OP_FROMALTSTACK` add 11 operations; 57 is the largest list, and the stand-alone `N = 79` would need 212): `W = 56·53·50·47·49·48·47·46·45 = 1596016142784000 ≈ 2^50.50`; at least 120 arrangements, in multiples of 120; forgery target 80.093 bits, the stand-alone theorem with `N = 57`; nonce count without the signer's filter `≈ 2^36.547` (`2^31.717` stand-alone). That each branch of the shared script accepts the stand-alone relation is not formalized | `shared57_resources`, `pinWays_shared57`, `card_picks_shared57`, `pinWays_shared57_log`, `arrangementCount_shared57`, `shared57_forgery_80`, `shared57_nonce_80` | `PinsShared57` |
| Not in the paper: the same layout with a coin lender co-signing the default path | `<key> OP_CHECKSIGVERIFY` adds one operation (12 in all), so `N = 55` is the largest list: `W = 54·51·48·45·47·46·45·44·43 = 1094982107155200 ≈ 2^49.96`; at least 120 arrangements; forgery target 80.093 bits, the stand-alone theorem with `N = 55`; nonce count without the signer's filter `≈ 2^37.090`. That the extra signature, required in addition to the PQSB one, does not weaken the bound is an argument about Script, not formalized | `shared55_resources`, `pinWays_shared55`, `card_picks_shared55`, `pinWays_shared55_log`, `arrangementCount_shared55`, `shared55_forgery_80`, `shared55_nonce_80` | `PinsShared55` |
| Section 6.3, "Resources"; Appendix C (PQSB-segwit implementation), "Resource counts" and "Transaction size" | 201 operations; `N ≤ 402 - 31h - 11p`, so at most 79 commitments; 1,985 script bytes; witness at most 3,909 bytes, weight 4,411, 1,103 virtual bytes | `segwit_ops`, `pinOps_le_iff`, `segwit_max_commitments`, `segwit_bytes`, `segwit_witness`, `segwit_witness_items` | `PinsResources` |
| Not in the paper: earlier lock without pins | Expected position lookups `Q_lookup`, and `Q_nonce = 1/θ`, for `N` commitments and `h` positions | `segwit_nopins_lookups` | `Work` |
| Not in the paper: earlier lock without pins | `Q_nonce ≈ 2^37.886` and `Q_lookup ≈ 2^37.890` for 90 commitments and ten positions | `segwit_nopins_Q_nonce`, `segwit_nopins_Q_lookup` | `Params` |
| Not in the paper: earlier lock without pins | Target 80.195 bits, with terms `2^-80.209` and `2^-86.875`; other lengths give 64.209, 72.209, 88.194, 96.193 and 104.189 bits | `segwit_nopins_target_80`, `segwit_nopins_terms_80`, `segwit_nopins_curve_targets` | `Params` |
| Not in the paper: variant without pins, 121 commitments and nine positions | Target 84.530 bits; `Q_nonce ≈ 2^41.221` | `segwit_nopins_target_nine`, `segwit_nopins_nine_Q_nonce` | `Params` |
| Not in the paper: earlier lock without pins | 2,205 script bytes, 201 operations, at most 90 commitments at ten positions, witness and 1,173 vbytes, ratio to an 88-commitment layout | `segwit_nopins_bytes`, `segwit_nopins_ops`, `segwit_nopins_max_commitments` (first part), `segwit_nopins_witness`, `descFactorial_ratio` | `Resources` |
| Not in the paper: variant without pins, 121 commitments and nine positions | 2,861 script bytes, 201 operations, witness and 1,289 vbytes | `segwit_nopins_nine_selection_bytes`, `segwit_nopins_nine_bytes`, `segwit_nopins_nine_ops`, `segwit_nopins_nine_witness` | `Resources` |
| Not in the paper: earlier lock without pins and its variant | Fees of 2,698 and 2,965 satoshis | `fees`, conjuncts 2 and 3 | `Resources` |

### Lemma 1 as stated in Lean

```lean
theorem lemma1 (C : CurveData q E) (hq : q ≠ 2)
    (hfr : ∀ U : E, U ≠ 0 → C.xc U = C.r → U = C.R ∨ U = -C.R)
    (hneg : C.c ≤ (-C.r).val)
    (D : ℕ) (s : ZMod q) (y0 y1 : Fin 256 → ZMod q) :
    ((univ.filter fun z : ZMod q × ZMod q => RelaxedAccepts C D s y0 y1 z.1 z.2).card : ℚ)
        / (q : ℚ) ^ 2
      ≤ pD C D + DeltaD C D
```

`RelaxedAccepts C D s y0 y1 z0 z1` says that some witness exists: keys `A, B` and a short
signature `T = (x, t, v)` with nonzero scalars, `7 + Len(x) + Len(t) ≤ D`, and all four ECDSA
checks accepting. The witness is quantified after the digests, so it may depend on them.
`y0, y1` are the digests for the other hash-type bytes and are arbitrary. `pD` and `DeltaD` are
`4 L_b / q` and `4 L_c / q + 256 (16 K_D + 48 J_D) / q²`, with `K_D` and `J_D` defined as the
cardinalities in the paper.

The two hypotheses say that `R, -R` are the only points with first component `r`, and that
`q - r ≥ p_curve - q`. `lemma1'` derives the first from `r ≥ p_curve - q`. `lemma1_secp`
discharges both for the secp256k1 constants, for every byte limit `D`.

## Model and hypotheses

The proofs are about the following model. Each item is a place where the Lean statement and the
paper's informal statement have to be compared by a reader.

1. **The curve group** is a vector space `E` over `ZMod q` with `q` prime, a generator `G ≠ 0`,
   and a first-component map `xc : E → ZMod q`. The structure `CurveData` assumes that opposite
   points share a first component, and that a first component `x` has at most two nonzero
   points, or four when `x < c` (`c = p_curve - q`). These are the facts used in Appendix A.
   Nothing about discrete logarithms is assumed. The secp256k1 group order, its primality, the
   fiber bound and the value of `r = xcoord(G/2)` are hypotheses, not theorems. The value of
   `secpR` was checked outside Lean by computing `R = κG` and confirming `R + R = G`.
   `Toy.lean` gives a model for every odd prime, so the hypotheses are consistent.
2. **ECDSA verification** is the predicate `ECV` of the opening of Section 5: `Q ≠ 0`,
   `r, s ≠ 0`, `U = s⁻¹(yG + rQ) ≠ 0`, `xcoord(U) = r`. Signature scalars are integers in
   `[1, q-1]`.
3. **DER lengths**: `Len(x) = bitlength(x) / 8 + 1`. Strict-DER rules beyond the length bound
   are not modelled. Dropping them only enlarges the accepted set.
4. **Probabilities are counts.** Lemma 1 counts canonical digest pairs `(z_0, z_1)` in
   `(ZMod q)²` for arbitrary fixed digests of the other hash types. The step from this count to
   "a fresh trial" is the random-oracle model of Section 4.5, to which Lemma 1 refers.
5. **The random oracle** in `Search` is a uniform function from a finite label set to a finite
   challenge set, and the adversary is a decision tree of adaptive queries. One query returns a
   label's whole challenge, which is at least as strong as component-wise queries. The accepting
   sets are fixed before the oracle is sampled. In the proof of Theorem 2 (Appendix F) this is
   the situation of Step 3, after Step 1 has made every signing label fresh: the released base
   signature is independent of the challenges at every other label.
6. **Expected work** uses the paper's independent-trial model, which is the hypothesis of
   Proposition 2: `expectedWork A S = ∑' t, (1 - S)^t * A`.
7. **Numerical statements** are exact integer inequalities checked by the kernel. For example
   `Δ_59 ≈ 2^-82.304` is certified as `2^-82.305 < Δ_59 < 2^-82.303`. Each figure checked this
   way is confirmed to within one unit in its last decimal place.
8. **Shared digests.** `relaxed_alpha_shared` takes `z_0 = z_{i+1}` and `z_1 = z_i` at position
   `i`, following `d_i = (z_i - z_{i-1}) / κ` in Appendix B. `relaxed_alpha_shared'` proves the
   same bound with the two roles exchanged.

## Not formalized in this library

- **Theorem 1** (Section 3.3) is proved in `introspection-lean`, not here. **Corollary 1**
  (Section 3.4, security with retries) is not in this library.
- **Theorem 2 as a whole** (One-time unforgeability in Script, Section 4.6; proof in
  Appendix F). The game of Definition 3, the malleable multi-time signature of Definition 4,
  the simulatable search of Definition 5, the nonce term `ε_ρ` with the coupling of signing to
  fresh labels (Step 1), and the base-signature term `ε_H` (Step 2) are not modelled. What is
  proved is the last term: the per-label bounds `α` and the adaptive search bound
  `(Q+1) ∏ α_i` (Step 3).
- **Proposition 1** (commit-and-reveal signatures, Section 4.2) is proved in `introspection-lean`
  for plain commitments, not here.
- **Lemma 2** (Implementation soundness, Appendix D.3) and the selection argument for
  PQSB-segwit (Appendix C, "Selection and opening checks"). Both need a formal semantics of the
  Script interpreter (stack operations, `CHECKMULTISIG`, signature hashing with `FindAndDelete`
  and `CODESEPARATOR`). Only arithmetic that Lemma 2 relies on is checked (`legacy_depths`,
  `legacy_boundary`, the resource counts of PQSB-legacy).
- **PQSB-segwit**: the factor 0.95 in the signer's success probability, which the paper estimates by
  sampling; that the script follows the pool rule (Appendix C argues this, and it needs a
  semantics of the Script interpreter); and hashes and tags, which are not modelled, entries
  being indices.
- **Proposition 3**: its last sentence, that the factors of the slots multiply, and the case of
  equal subset sizes, which the paper leaves open.
- **Appendix E**: the reused-subset-hash correction (`δ`, `W_+`) and the moments of `T_ρ`.
  The PQSB-legacy trial counts such as `2^28.712` are not evaluated, since they involve
  `(1 - p)^m` with `m` near `7 · 10^7`.
- **Section 8.3 (Interpreting the security level)**: security at rest and in flight, the
  comparison of forgery work with mining rewards, and the discussion of quantum attacks.
- Section 5.2.3: the remark that zero keys occur with probability at most `2h/q`.
- QSB and PQB (Section 5.1), which the paper only describes.

## Files

| File | Contents |
| --- | --- |
| `DER.lean` | `Len`, `L_a`, `K_D`, `J_D`, `n_a` (Section 5.2.4, Appendix A.4) |
| `Distance.lean` | `dist_q`, `W_L`, the distance predicate, counts (Section 5.2.1) |
| `ECDSA.lean` | `ECV`, `CurveData`, Section 5.2.3 |
| `Lemma1.lean` | the relaxed predicate, the exceptional set, Lemma 1 (Section 5.2.4, Appendix A) |
| `Counting.lean` | assignments, Section 5.2.2, differences |
| `Packing.lean` | separated scalars under `4N(L+1) < q` (Section 5.2.1) |
| `Shared.lean` | Appendix B |
| `Alpha.lean` | `α` bounds for the three layouts |
| `Search.lean` | adaptive random-oracle search bound (last term of Theorem 2) |
| `Legacy.lean` | PQSB-legacy, Section 7.2.2 |
| `Work.lean` | expected-work formulas (Sections 4.5, 7.1, 7.2.3) |
| `Params.lean` | secp256k1 constants and numerical bounds |
| `Resources.lean` | resource-count arithmetic |
| `Simulate.lean` | search simulators, Proposition 3 (Section 5.2.6) |
| `Pins.lean` | the pool rule, the count `W`, arrangements (Sections 6.2, 6.3) |
| `PinsAlpha.lean` | chained-digest bound with arrangements (Appendix B) |
| `PinsParams.lean` | numerical targets of the lock with pins |
| `PinsResources.lean` | resource counts of the lock with pins (Appendix C) |
| `PinsLevel91.lean` | the 91.42-bit lock of Table 1: count `W`, arrangements, forgery target, nonce count, resources |
| `PinsShared57.lean` | the shared two-lock layout of bivium-pqsb, 57 commitments: operation budget, count `W`, arrangements, forgery target, nonce count |
| `PinsShared55.lean` | the same layout with a coin lender's `CHECKSIGVERIFY` on the default path, 55 commitments |
| `Toy.lean` | a model of the hypotheses |
