# Stack-slot allocation for the Silverscript compiler

Proposal: shrink compiled covenant scripts by 25-30% with a codegen change only.
No language syntax, artifact schema, or witness change. Evidence and expected
figures come from the KOC contracts in this repository, compiled with the
Silverscript toolchain and re-choreographed by hand as raw txscripts
(`src/rawscript/`). [Measurements](measurements.md) · [Raw scripts](../src/rawscript/)

## The finding

An opcode-histogram diff of the Argent-compiled KOC1 vault redeem against the
hand-written raw equivalent (same logic, same 960 chain hashes) attributes
nearly the whole size gap to one thing: positional stack addressing.

| Component | Compiled | Raw | Delta |
| --- | ---: | ---: | ---: |
| `OpPick`/`OpRoll` + index pushes (483 ops) | 950 B | 0 | -950 |
| `OpNip` | 752 B | 0 | -752 |
| `OpOver` | 464 B | 2 B | -462 |
| `OpDup` surplus, `OpDrop` | 539 B | 280 B | -259 |
| Altstack parking (`ToAlt`/`FromAlt`, 66 values) | 2 B | 663 B | +663 |
| Literals and slicing (`OpData*`, `OpSubstr`, `OpSize`) | ~700 B | ~340 B | -360 |
| Digit arithmetic (`Mod/Add/Mul` vs `Sub/Else` spine) | 537 B | 439 B | -98 |
| `OpBlake3`, `OpLessThan` (the actual verifier) | 1156 B | 1156 B | 0 |
| **Total** | **6586 B** | **4157 B** | **-2429** |

The compiled column is current. The raw columns in this section were
histogram-diffed at the raw family's earlier baseline (KOC1 4598 B, KOC2
vault 5142 B); the raw scripts have since shed parking, literal and
operand cost and then gained the Argent-parity hardening (single-copy
witness fields with in-script duplication, full pay-path requires,
per-lane word-width checks, signature-script length pins), netting
4157 B on KOC1, so the component rows are indicative, not exact.

KOC2 shows the same shape (addressing -2333 B, parking +704 B).
Of 6178 instructions in the compiled KOC1 script, 1699 are pure shuffling: 27%.
The verifier core compiles identically in both. The tax is diffuse: the
unrolled 64-lane body is not even byte-periodic (baked indices differ per
lane), so there is no hot loop to carve out. Script units drop in proportion
(178,511 vs 136,110, 76.2%) because deep stack indexing is metered by depth.

## Where the tax originates in the compiler

`silverscript-lang/src/compiler/stack_bindings.rs`. The compiler keeps a
symbolic shadow stack (`StackBindings`, an `IndexSet` of names where index
equals depth) and every variable access is emitted through one of three
helpers:

- Read: `emit_copy_binding_to_top` -> `pick_from_depth(d)`. Depth 0 is `OpDup`
  (1 B), depth 1 is `OpOver` (1 B), depth >= 2 costs an index push plus
  `OpPick` (2-3 B).
- Reassign: `emit_update_stack_for_rebinding` -> `drop_from_depth(d + 1)`.
  Depth 1 is `OpNip` (1 B), deeper costs index + `OpRoll` + `OpDrop` (3-4 B).
  The 752 `OpNip`s are almost entirely this: every `x = f(x, ..)` where `x`
  sits below the freshly computed right-hand side.
- Control-flow joins: `emit_stack_reordering`, a permutation helper that
  already uses the altstack as scratch.

A binding's depth is its birth order. Nothing minimizes read cost: a variable
born early and read 64 times pays full indexing on all 64 reads. The fix is
classic register allocation with the data stack and altstack as two register
banks, applied at this one choke point.

## Design

### Phase A: operand scheduling peephole (mechanical, safest, biggest single win)

Schedule operand emission so consumed values are already at the top, instead
of copying them up and nipping the old slot afterwards.

- Rebind pattern `x = <expr using x>`: roll `x` to the top *first* when the
  dataflow allows it to be consumed in place, instead of
  pick-expr-binop-nip. Each eliminated `OpNip` or `Roll/Drop` pair saves 1-4 B.
  At KOC1's density this alone is worth roughly 0.7-1.1 KB.
- Commutative binop flip: when the second operand is at depth 0 and the first
  is deeper, emit the deeper one first and flip the operation (`OpAdd`,
  `OpEqual`, `OpNumEqual`, boolean ops). `OpSub`/comparisons only flip if the
  operands swap sides legally.
- `pick_from_depth(1)` after a push of the top binding = `OpOver` fold;
  `pick`-`pick`-binop with adjacent depths collapses to `OpDup`/`OpOver`.

Peephole runs on the emitter helpers, so it composes with everything below.

### Phase B0: usage-weighted layout ordering

A binding's depth does not have to be its birth order. The shadow-stack
layout is a compiler-internal fiction: depth is observable only through the
emitted pick/roll indices, so the layout may be permuted freely wherever
every emitter agrees on the new order. Formally, choosing the order is
weighted minimum-cost coloring (color = depth, weight = use count), but the
ISA cost curve is a cliff rather than a slope: reads at depth 0-1 cost 1 B
(`OpDup`/`OpOver`), reads at depth >= 2 cost a flat 2-3 B. Ordering by
usage therefore collapses to keeping the two hottest live bindings at
depths 0-1 in each region with a use-count-sorted order below; the sort
stands in for the optimal coloring. See [Prior art](#prior-art).

The permutation machinery already exists. `emit_stack_reordering`
(`stack_bindings.rs`) transforms any layout into any target layout (local
opcode fast path, altstack suffix-rebuild fallback). If/else joins already
reconcile divergent layouts (`compile.rs`), so branch-local orderings work
today with one reorder at the merge, whose cost simply enters the budget.
Entry layouts are built from witness argument depths at function start:
the ABI fixes arrival order, but a single reordering right after the
arguments land amortizes over the whole body.

Mechanism: the Phase B dry pass records per-region weighted use counts;
each region's layout is chosen by descending use count, and one reordering
is emitted at region entry when its cost is below the projected read
savings. Rebindings already move the rebound binding to the top
(`emit_update_stack_for_rebinding`), so a static per-region ordering
composes with the existing dynamic behavior. Rolls and rebinds shift other
bindings' depths, which makes access cost state-dependent: the static
ordering is a heuristic guarded by the per-function bailout below, not an
optimum.

### Phase B: home allocation (linear scan over the binding timeline)

Per compiled function, run one dry pass that records the shadow-stack
timeline: for each binding, its def point, use count, and the depth of every
access (the `debug_recording` timeline is prior art for tracking this). Then
choose a home per binding:

- **Stack home** (current behavior). Read cost = 1 B at depth 0-1, 2-3 B at
  depth >= 2.
- **Altstack home**: `OpToAltStack` (1 B) at def, `OpFromAltStack` (1 B) per
  fetch. Break-even: a binding read twice at depth >= 2 costs 3 B instead of
  4-6 B; single-read bindings stay on the data stack.
- **Rematerialize** for constants: re-push when the push is cheaper than the
  reads it replaces.

Constraint: altstack fetches are LIFO. The allocator assigns alt homes to
binding sets whose use intervals nest or are disjoint (a stack-coloring
problem, the same discipline the hand-written emitters use when they park the
witness in exact reverse-fetch order). Interleaved lifetimes either re-park
after a mid-lifetime fetch (1 B) or fall back to a stack home. Allocation
input and output must use ordered structures (`IndexSet`/`IndexMap`) so the
bytecode stays deterministic.

Emission becomes two-pass: pass one records the timeline, pass two emits with
homes. Fixed-width encodings or a re-run to fixpoint handle the rare case
where a home choice changes downstream push widths (the raw builders already
use a two-pass self-length fixed point for the same reason).

### Phase C (separate, optional): literal slimming

Constant folding: derive repeated wide constants from stack values
(`x XOR x` instead of a 33 B zero push), bake slice offsets instead of
recomputing them. Worth ~0.4 KB on KOC1 but independent of allocation.

## Invariants the allocator must hold

- The altstack is already used as balanced scratch by `emit_stack_reordering`
  and once across the multi-entry dispatch prologue (selector parking,
  `compile.rs` around line 256). Both are balanced before entry bodies run.
  Allocator homes therefore live above those uses; assert the altstack depth
  at every region boundary in debug builds.
- The compiled ABI is untouched: entry selector dispatch, witness argument
  order, and state layout bytes do not change. Only instruction selection
  inside a function body does. P2SH addresses and deployed bytecode hashes
  change (inherent to any size fix); debug info is regenerated on pass two.
- Per-function bailout: if the allocator's cost estimate is worse than the
  current layout, emit the old way. Guarantees no regression on small
  scripts.

## Validation

1. Differential harness: compile the contract corpus before and after, run
   both bytecode variants through `TxScriptEngine` on the existing test
   vectors (`silverscript-lang/tests/examples`, plus this repository's KAT,
   full-tx, and mutation suites as an external covenant-heavy corpus), assert
   identical accept/reject on every vector.
2. Size snapshots per contract in CI, with the expected band: KOC1 6586 B to
   roughly 4.8-5.3 KB (Phase A+B; the hand-written 4157 B also uses Phase C
   tricks), KOC2 7073 B to roughly 5.4-5.9 KB. Units should drop 15-20%.
3. Determinism: compile twice, byte-equal artifacts.

## Scope of the change

**Compiler-only.** The `.sil`/`.ag` grammar, the artifact schema, the witness
format, the runtime, and node consensus rules are all unaffected. What
changes: `compiled.bytecode` contents (smaller, new hash, redeploy to take
effect), regenerated debug source maps, and snapshot tests. The parser,
typechecker, tree-sitter grammar, and debugger need no changes (the debugger
already steps raw opcodes).

Rejected alternative: an `asm!` escape hatch. It could reach byte parity
immediately, but the histogram shows the waste is diffuse, so partial escape
captures almost nothing; a whole-body escape deletes exactly the checked,
typed stack model that is the language's value, converting size bugs into
fund-loss bugs. Allocation keeps every guarantee while removing the same
bytes.

Estimated effort: Phase A one to two weeks, Phase B0 about one week once
the dry pass exists, Phase B three to five weeks including the differential
harness.

## Prior art

- [Sethi-Ullman numbering](https://dl.acm.org/doi/10.1145/321607.321620)
  (Sethi & Ullman, JACM 1970), with the DAG treatment in
  [Aho-Johnson-Ullman](https://doi.org/10.1145/321992.322001) (JACM 1977):
  evaluate the higher-need subtree first; Phase A's consume-in-place and
  commutative flip.
- [Bruno & Lassagne](https://doi.org/10.1145/321892.321901) (JACM 1975):
  optimal code generation for stack machines.
  [Bruno-Sethi](https://doi.org/10.1145/321958.321971) (JACM 1976) proves
  the DAG case NP-complete, which is why every phase here is a heuristic
  with a bailout rather than an optimal algorithm.
- Stack allocation, [Maierhofer & Ertl 1998](https://doi.org/10.1007/BFb0026432)
  and [Park et al. 2011](https://elc.yonsei.ac.kr/assets/papers/pdf/treegraphs.pdf):
  mapping values onto an operand stack to minimize manipulation; the field
  name for Phase B.
- Usage-weighted spill prioritization,
  [Quong & Chen 1993](https://docs.lib.purdue.edu/ecetr/232/), and solc's
  Yul StackCompressor + Rematerialiser ([Solidity optimizer
  docs](https://docs.soliditylang.org/en/latest/internals/optimizer.html)):
  Phase B's home classes and rematerialization.
- Minimum-cost (sum) coloring,
  [Mitchem & Morriss 1997](https://doi.org/10.1016/S0012-365X(96)00005-2)
  and [Salavatipour 2003](https://doi.org/10.1016/S0166-218X(02)00249-4):
  the formal shape of Phase B0, with color = depth and weight = use count.
- [CashScript compiler thesis](https://staff.fnwi.uva.nl/a.s.z.belloum/MSctheses/MScthesis_Rosco_Kalis.pdf)
  (Kalis, section 5.1.5): `OP_ROLL` on a variable's final use and an
  explicit call for improved stack ordering from known future uses, in a
  sibling Script compiler; the closest published prior art for Phase B0.
- Next-use local allocation (Fraser-Hanson's lcc allocator, surveyed by
  [Cooper-McKinley-Torczon](https://www.clear.rice.edu/comp512/Lectures/Papers/survey.pdf)):
  the dynamic counterpart when regions are too short to justify a reorder.
