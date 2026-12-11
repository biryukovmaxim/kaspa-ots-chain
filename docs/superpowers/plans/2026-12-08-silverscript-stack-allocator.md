# Silverscript Stack-Slot Allocator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement the stack-slot allocator (Phases A, B0, B of the proposal) in the local Silverscript fork, and make kaspa-ots-chain consume the upgraded compiler so covenant bytecode shrinks ~25-30% with zero behavior change.

**Architecture:** Argent (ots-chain's git dep) transpiles `.ag` → `.sil` and calls `silverscript-lang` 1.0.2 (crates.io) for `.sil` → bytecode. The size tax lives in silverscript's `StackBindings` shadow-stack model (`silverscript-lang/src/compiler/stack_bindings.rs`). We branch the local fork from upstream tag `v1.0.2` (the fork's checked-out `xmss-introspection-builtins` branch is ~80 commits stale; both of its custom commits were upstreamed), implement the allocator there behind a differential harness, and wire ots-chain to the fork via `[patch.crates-io]` — no argent fork needed.

**Tech Stack:** Rust (edition 2024, rustc 1.94), kaspa-txscript 2.2.0 engine, cargo `[patch.crates-io]`.

**Spec:** `docs/silverscript-stack-allocator.md` (kaspa-ots-chain, commit f9ff874) — read it before any task.

## Global Constraints

- Repos and branches:
  - Fork: `/home/maksim/RustroverProjects/kaspa/silverscript`, new branch `stack-allocator` from tag `v1.0.2`. Never touch `master`/`xmss*` branches.
  - ots-chain: `/home/maksim/RustroverProjects/kaspa/kaspa-ots-chain`, new branch `silverscript-upgrade` from current `raw-scripts` HEAD.
  - kaspa-xmss: `/home/maksim/RustroverProjects/kaspa/kaspa-xmss`, stay on `silverscript-migration-builtins`.
- Compiler-only change: `.sil`/`.ag` grammar, artifact schema, witness format, entry ABI (selector dispatch, witness argument order, state layout bytes) must not change. Bytecode contents and its hash change — that is expected.
- Per-function bailout: if the allocator's cost estimate is worse than the current layout for a function, emit the old way (spec: "Invariants the allocator must hold").
- Determinism: compiling the same contract twice must be byte-identical. Ordered structures (`IndexSet`/`IndexMap`) only (spec: Phase B constraint).
- Backward compatibility: every existing script source compiles and every existing test in all three repos passes **unmodified in its `.sil`/`.ag` source**. Test expectations about exact bytecode may be updated; test scripts may not.
- Phase C (literal slimming) is OUT of scope.
- Commit rules: **never** add `Co-Authored-By`, `Claude`, `🤖`, or `Generated with` lines to any commit message. Fork commit style: conventional (`feat(compiler): ...`).
- Delegation (user directive): implementation + commits by **opus** subagents; per-task review and design consults by **fable** subagents. Each implementer must run `ctx search "<topic>"` first for prior context and cite what it uses.
- The kaspa-xmss path dep `crates/xmss-script/Cargo.toml:76` points at the fork's **working tree** — the fork stays checked out on `stack-allocator` for the rest of the work.

## Review Focus

1. **Rebind misorder inside control flow** — `x = f(x)` where `x` is read again in the else-branch or after a join. Expected: engine-equivalence harness catches any wrong-value compile. Pinned by Task 2 (corpus must include control-flow-heavy examples) and Task 3's unit tests.
2. **Altstack imbalance** — an altstack home fetched on one branch path but not another, or crossing a region boundary, leaves `ToAlt`/`FromAlt` unbalanced and breaks every later spend of the UTXO. Expected: debug asserts at every region boundary (Task 5) plus a hand-broken mutation check that the harness fails (test-the-test step).
3. **Non-deterministic layout** — iterating a `HashMap` when choosing homes/orders produces different bytes per compile. Expected: compile-twice byte-equality assert (Task 2) stays on through Tasks 3-5.
4. **Debug info desync** — two-pass emission regenerates source maps; a stale map mislabels a runtime fault. Expected: existing debugger/debug-recording tests pass unmodified (Task 5).
5. **Small-script regression** — bailout fails to trigger and a tiny contract grows. Expected: harness asserts `new_size <= golden_size` for every corpus contract (Task 2), so Tasks 3-5 cannot land a net regression.

---

### Task 1: Branch from v1.0.2 and capture three-repo baselines

**Files:**
- Modify (only if v1.0.2 breaks old scripts): `kaspa-xmss/crates/xmss-script/tests/silverscript/**/*.rs` and any `.sil` under it — port minimally, keep semantics.

**Interfaces:**
- Produces: fork branch `stack-allocator` at v1.0.2 content; a baseline note (commit message or `docs/` note in kaspa-xmss if ports were needed) recording which kaspa-xmss tests failed against vanilla v1.0.2 and why.

- [ ] **Step 1: Baseline kaspa-xmss against the OLD fork checkout (before switching)**

Run: `cd /home/maksim/RustroverProjects/kaspa/kaspa-xmss && cargo test -p xmss-script --features silverscript`
Expected: PASS (record runtime; this is the pre-upgrade oracle state).

- [ ] **Step 2: Baseline ots-chain (untouched, argent git dep)**

Run: `cd /home/maksim/RustroverProjects/kaspa/kaspa-ots-chain && cargo test`
Expected: PASS.

- [ ] **Step 3: Create the fork branch**

Run: `cd /home/maksim/RustroverProjects/kaspa/silverscript && git switch -c stack-allocator v1.0.2`
Expected: clean switch (working tree has only untracked `.idea/`, `CLAUDE.md`).

- [ ] **Step 4: Baseline the fork at v1.0.2**

Run: `cd /home/maksim/RustroverProjects/kaspa/silverscript && cargo test --workspace`
Expected: PASS. If any failure, stop and report — v1.0.2 must be green before building on it.

- [ ] **Step 5: Re-run kaspa-xmss against v1.0.2 and port if needed**

Run: `cargo test -p xmss-script --features silverscript` (kaspa-xmss).
Expected: PASS. If failures come from v1.0.2 language changes between #147 and v1.0.2 (renames like `IfElse`→`Ternary`, removed `.reverse()`, explicit struct types, pragma rules), port the test scripts minimally — the ported script must stay semantically the same verifier. Do NOT port by weakening assertions.

- [ ] **Step 6: Commit kaspa-xmss ports (only if Step 5 required changes)**

```bash
git -C /home/maksim/RustroverProjects/kaspa/kaspa-xmss add -A crates/xmss-script
git -C /home/maksim/RustroverProjects/kaspa/kaspa-xmss commit -m "test(xmss-script): port SilverScript differential corpus to silverscript v1.0.2"
```

### Task 2: Differential harness with vanilla-v1.0.2 goldens (fork)

**Files:**
- Create: `silverscript-lang/tests/allocator_differential_tests.rs`
- Create: `silverscript-lang/tests/allocator_golden/` (one `<name>.bytecode.hex` + one `sizes.json` summary)

**Interfaces:**
- Consumes: `silverscript_lang::compiler::{CompileOptions, compile_to_sil_abi_artifact_with_options}` and the engine helpers in `tests/common.rs` (already used by `examples_tests.rs`).
- Produces: test `allocator_differential` (run via `cargo test -p silverscript-lang --test allocator_differential_tests`); golden regeneration with env var `UPDATE_GOLDEN=1`; a `sizes.json` shaped `{"<contract>": {"golden_bytes": N, "bytes": N}}` that Task 6's ots-chain measurement references for methodology only.

- [ ] **Step 1: Write the failing (empty-golden) test**

Test iterates a corpus: every `.sil` under `tests/examples/` that `examples_tests.rs` already compiles, plus the covenant fixtures `covenant_compiler_tests.rs` covers. For each entry it compiles fresh and asserts: (a) two compiles are byte-identical, (b) fresh bytecode size <= golden size, (c) for entries where the existing tests run engine vectors, both golden and fresh bytecode produce identical accept/reject on those vectors (reuse `tests/common.rs` transaction/engine helpers).

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p silverscript-lang --test allocator_differential_tests`
Expected: FAIL (no goldens).

- [ ] **Step 3: Generate goldens with the vanilla compiler and implement**

`UPDATE_GOLDEN=1 cargo test -p silverscript-lang --test allocator_differential_tests` writes goldens from the current (vanilla v1.0.2) compiler; commit them. Implementation note: engine-vector equivalence compares the accept/reject outcome class, not error strings.

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test -p silverscript-lang --test allocator_differential_tests`
Expected: PASS (golden == fresh while compiler is still vanilla: sizes equal, bytes equal).

- [ ] **Step 5: Test-the-test**

Temporarily flip one opcode emission (e.g. make `emit_copy_binding_to_top` push a redundant `OpNop` after the pick), confirm the harness FAILS on byte-drift or engine mismatch, revert.
Expected: harness catches a deliberate codegen change.

- [ ] **Step 6: Commit**

```bash
git add silverscript-lang/tests/allocator_differential_tests.rs silverscript-lang/tests/allocator_golden
git commit -m "test(compiler): differential harness with v1.0.2 golden bytecode"
```

### Task 3: Phase A — operand scheduling peephole (fork)

Three commits from one task; each peephole is independently gated by the harness.

**Files:**
- Modify: `silverscript-lang/src/compiler/stack_bindings.rs`, `silverscript-lang/src/compiler/compile.rs` (rebind/binop emission sites)
- Modify: existing compiler tests with hardcoded bytecode expectations (`tests/compiler_tests.rs` and kin) — expectation updates only
- Test: new unit tests in `tests/compiler_tests.rs` style asserting emitted opcode sequences per transformation

**Interfaces:**
- Consumes: `StackBindings::{emit_copy_binding_to_top, emit_update_stack_for_rebinding, emit_move_binding_to_top, emit_stack_reordering}` (all exist at v1.0.2).
- Produces: no new public API; internal emission changes only.

- [ ] **Step 1: Fable design consult (tough-question gate)**

Dispatch a **fable** read-only consult with the spec and these questions: (1) exact legality conditions for consume-in-place rebind (`x = expr` where expr reads `x`) given that `emit_move_binding_to_top` rolls and reindexes the model — which multi-read RHS shapes are legal, and what happens when temporaries are already pushed; (2) the commutative-flip whitelist for kaspa opcodes and when non-commutative ops may legally flip; (3) where the pick-fold peephole should live so it composes with debug source-map recording. Fold its answers into the implementation before writing code.

- [ ] **Step 2: A1 consume-in-place rebind — failing test first**

Unit test: a contract with `x = f(x, y)` shapes asserts the emitted sequence contains no `OpNip`/roll-drop pair for the rebind and still evaluates correctly through the engine. Then implement per consult answer (roll-first via `emit_move_binding_to_top` when legal; keep the old path otherwise).

- [ ] **Step 3: Verify and commit A1**

Run: `cargo test -p silverscript-lang` (whole suite — hardcoded bytecode expectations updated where the sequence changed).
Expected: PASS including `allocator_differential_tests`.
Commit: `feat(compiler): consume bindings in place on rebind (phase A1)`.

- [ ] **Step 4: A2 commutative binop flip — failing test first, implement, verify, commit**

Test: deeper-first operand emission with flipped commutative op asserts the deeper operand's `pick` disappears. Commit: `feat(compiler): commutative binop operand scheduling (phase A2)`.

- [ ] **Step 5: A3 pick folds — failing test first, implement, verify, commit**

`pick_from_depth(1)` after a push of the top binding folds to `OpOver`; adjacent-depth pick-pick-binop collapses to `OpDup`/`OpOver`. Commit: `feat(compiler): pick folding peephole (phase A3)`.

- [ ] **Step 6: Record Phase A size deltas**

After A3: report per-corpus `golden_bytes` vs `bytes` from `sizes.json` regeneration (do not commit goldens — they are the vanilla reference; regenerate `sizes.json` and include the numbers in the final commit message of the task).
Expected: net size reduction, no corpus entry larger than golden.

### Task 4: Phase B0 — usage-weighted layout ordering (fork)

**Files:**
- Modify: `silverscript-lang/src/compiler/compile.rs` (dry pass + region entry), possibly `stack_bindings.rs`
- Test: unit tests in `tests/compiler_tests.rs` + harness

**Interfaces:**
- Consumes: `emit_stack_reordering` (layout permutation), `debug_recording.rs` (prior art for the recording pass).
- Produces: internal `UseCounts` recording (ordered `IndexMap<&str, u64>` per region); no public API.

- [ ] **Step 1: Fable design consult**

Questions: (1) region definition (function body vs control-flow region) and where joins make a local ordering net-negative; (2) the cost guard formula — reorder cost (from `Permutation` machinery) vs projected read savings using the depth-cliff cost model (1 B at depth 0-1, 2-3 B at depth >= 2), given rebindings dynamically move bindings to top; (3) entry-layout reordering right after witness args land.

- [ ] **Step 2: Failing test — hot variable must land at depth 0/1**

Synthetic contract: one binding read many times, others cold. Test asserts the read site emits `OpDup`/`OpOver` (not `OpPick` + index push) and the engine still accepts. Implement the dry pass + per-region descending-use layout + guarded entry reorder.

- [ ] **Step 3: Verify whole suite + harness, commit**

Run: `cargo test -p silverscript-lang`.
Expected: PASS; sizes strictly improved over Phase A on control-heavy corpus entries; no entry above golden.
Commit: `feat(compiler): usage-weighted stack layout ordering (phase B0)`.

### Task 5: Phase B — home allocation over the binding timeline (fork)

**Files:**
- Create: `silverscript-lang/src/compiler/allocator.rs` (timeline, home choice, cost model)
- Modify: `silverscript-lang/src/compiler/compile.rs`, `stack_bindings.rs`, `mod.rs` (module wiring)
- Test: unit tests + harness

**Interfaces:**
- Consumes: the Phase B0 dry pass; `ScriptBuilder::{add_op, roll_from_depth, drop_from_depth}`; altstack ops via existing builder helpers.
- Produces: internal `Home` enum `{Stack, Alt, Rematerialize}`; two-pass emission entry (pass 1 records timeline, pass 2 emits with homes; re-run to fixpoint if push widths changed).

- [ ] **Step 1: Fable design consult**

Questions: (1) LIFO nesting constraint formalization for altstack homes and the re-park fallback; (2) interaction with the multi-entry dispatch prologue's altstack use (spec invariant: allocator homes live above it; debug asserts at every region boundary); (3) rematerialization cost rule for constants; (4) fixpoint termination bound for width changes.

- [ ] **Step 2: Failing tests**

(a) Synthetic contract where a binding read twice at depth >= 2 gets an altstack home: assert `OpToAltStack` at def, `OpFromAltStack` per fetch, no deep picks, engine accepts. (b) Bailout test: a tiny contract where allocation would cost more — assert bytecode equals the Phase-B0 output (allocator declined). (c) Region-boundary debug assert fires on a hand-imbanced layout (test-the-test).

- [ ] **Step 3: Implement allocator + two-pass emission**

Per spec Phase B and consult answers. Ordered structures only. Per-function bailout gated on the cost estimate.

- [ ] **Step 4: Verify whole suite + harness + determinism, commit**

Run: `cargo test --workspace` (fork — includes debugger/debug-info tests).
Expected: PASS; compile-twice byte-equality holds; sizes improved; no corpus entry above golden.
Commit: `feat(compiler): stack/altstack home allocation with per-function bailout (phase B)`.

### Task 6: Wire ots-chain to the fork and measure

**Files:**
- Modify: `Cargo.toml` (kaspa-ots-chain) — add patch table
- Modify: `docs/measurements.md`, `docs/silverscript-stack-allocator.md` (implemented note + measured numbers)

**Interfaces:**
- Consumes: fork branch `stack-allocator` working tree at `../silverscript`.
- Produces: `[patch.crates-io]` entries; measured size/units table.

- [ ] **Step 1: Add the patch table**

```toml
[patch.crates-io]
silverscript-lang = { path = "../silverscript/silverscript-lang" }
silverscript-abi = { path = "../silverscript/silverscript-abi" }
silverscript-core = { path = "../silverscript/silverscript-core" }
```
All three are required: argent directly depends on `silverscript-abi` from crates.io while the patched `silverscript-lang` depends on it by path — patching only `lang` would create two distinct `silverscript-abi` crate instances and type-mismatch on `Artifact` re-exports. Verify with `cargo tree -d` that no silverscript crate is duplicated.

- [ ] **Step 2: Full ots-chain suite on the upgraded compiler**

Run: `cargo test` (ots-chain).
Expected: PASS — every old `.ag` contract (`contracts/*.ag`) compiles and every KAT/full-tx test passes with smaller bytecode.

- [ ] **Step 3: Measure and document**

For each contract in `contracts/`: bytecode size and script units before (git stash the patch table, rebuild, record) and after. Update `docs/measurements.md` with the table; add an "Implemented" section to `docs/silverscript-stack-allocator.md` with actual vs projected figures (projected: KOC1 6586 → ~4.8-5.3 KB, units -15-20%).

- [ ] **Step 4: Commit (branch `silverscript-upgrade`)**

```bash
git checkout -b silverscript-upgrade
git add Cargo.toml Cargo.lock docs/measurements.md docs/silverscript-stack-allocator.md
git commit -m "Use the upgraded Silverscript compiler via local fork patch"
```

### Task 7: kaspa-xmss end-to-end verification

**Files:**
- Modify: only if the allocator (not v1.0.2, already handled in Task 1) broke something.

- [ ] **Step 1: Run the differential KATs against the upgraded fork**

Run: `cd /home/maksim/RustroverProjects/kaspa/kaspa-xmss && cargo test -p xmss-script --features silverscript`
Expected: PASS. These are the oldest "old written scripts" in the user's estate — raw-vs-silverScript differential KATs.

- [ ] **Step 2: Commit only if changes were required** (fix the compiler, not the tests, unless the test encoded vanilla codegen bytes — then update the expectation and say so in the commit message).

### Task 8: Whole-branch fable review and fixes

- [ ] **Step 1: Dispatch a fable reviewer** over both branches (`stack-allocator` in the fork vs `v1.0.2`; `silverscript-upgrade` in ots-chain vs `raw-scripts`; kaspa-xmss commits if any) with the spec attached. Focus: the five Review Focus lines above, soundness of legality conditions, bailout coverage, determinism.
- [ ] **Step 2: Implementer (opus) fixes confirmed findings**, re-running the affected suites; reviewer re-checks until clean.
- [ ] **Step 3: Final verification sweep**: `cargo test --workspace` (fork), `cargo test` (ots-chain), `cargo test -p xmss-script --features silverscript` (kaspa-xmss) — all green, evidence pasted in the final report.
