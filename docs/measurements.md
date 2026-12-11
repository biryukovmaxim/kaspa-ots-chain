# Cost of an authorized payment

The ordinary KOC1 payment takes **8,711 input-script bytes and 178,511 VM script units**. The repository’s packed Lamport benchmark uses the same payment shape and takes **35,842 bytes and 1,804,550 units**. That is a 75.7% reduction in the full input script and a 90.1% reduction in metered work for these fixtures. Both spends include their actual Argent-compiled redeem scripts. The fixture funder creates a valid single-output genesis covenant from a synthetic previous outpoint. [Lamport contract](../bench/lamport.ag) · [Rust benchmark](../bench/lamport.rs)

| Metric | KOC1 payment | KOC1 terminal rollover | Packed Lamport payment |
| --- | ---: | ---: | ---: |
| Public key commitment | 32 B | 32 B | 32 B |
| Cryptographic witness including successor | 2,112 B | 2,112 B | 16,416 B |
| Compiled redeem script | 6,586 B | 6,586 B | 19,414 B |
| Full input signature script | 8,711 B | 8,711 B | 35,842 B |
| Consensus transaction size estimate | 8,998 B | 8,998 B | 36,129 B |
| Executed VM script units | 178,511 | 178,873 | 1,804,550 |
| Declared input compute budget | 17 | 17 | 180 |
| Compute mass | 11,428 | 11,428 | 54,859 |
| Transient mass | 35,992 | 35,992 | 144,516 |
| Contextual storage mass | 1,011 | 1,013 | 1,011 |
| P2SH signature-op count | 0 | 0 | 0 |
| Calculated default relay fee floor (sompi) | 1,799,600 | 1,799,600 | 7,225,800 |

An otherwise empty block fits **27 independent KOC1 payments** with these amounts. Dividing the transient mass limit of 1,000,000 by 35,992 gives room for 27 whole payments. The compute and storage limits admit 43 and 494 respectively.

The first input holds 200 KAS. Each payment sends 10 KAS, sets a fixture fee of 0.5 KAS and keeps the rest as vault change. The script authorizes the implied fee through the amounts. Storage mass depends on output values. The relay calculation uses the pinned default policy and does not predict inclusion or fees on a live node. The v1 size estimate is Rusty Kaspa's mass-accounting size. Budget units and VM script units are different quantities, and each valid input receives a free allowance before purchased budget applies. [Kaspa script pricing](https://docs.kaspa.org/programmability/script-pricing)

## What accounts for the difference

* **The fairer Lamport baseline.** The attached proposal estimates 8 KiB of selected secrets plus 16 KiB of public hashes. Our baseline sends the 8 KiB of selected secrets and only the 8 KiB of hashes for the opposite bits. It recovers the 512 ordered endpoints in eight-bit blocks and checks one flat commitment. Each result in the table comes from running this 16 KiB opening through the VM. The attachment's roughly 30 KiB all-in figure was an estimate for a different layout.
* **Signer work replaces witness bytes.** KOC1 sends 64 intermediate values (2,048 B) and a 32-byte salt. Recovering the public key costs exactly 480 chain hashes, versus Lamport's 256 hashes of selected secrets. VM work still falls because Kaspa also charges for moving data on the stack. The cost of handling a 16 KiB proof and its recovered public key matters more than the difference in these two hash counts.
* **The sum check has a cheap script implementation.** Seven digest bytes fit in one positive script integer with room for the calculation. The contract sums their high and low nibbles in parallel and uses reduction modulo 255 to extract the exact total. It checks the sum before doing the 480 hash steps. The final four bytes are zero-padded. The verifier assembles endpoint data in four groups, then hashes one flat byte string. No internal group hashes or authentication tree are needed. [Algorithm and arithmetic](cryptography.md)
* **The base trades witness against code.** A base-256 candidate needs 1,024 B of chain values, but the compiler must emit code for up to 255 steps per lane. Base 16 gave the smallest total within the seven generated alternatives. The specialized shipped implementation saves a further 815 redeem-script bytes over the generic base-16 compiler result. [Profile sweep](profiles.md)

## What raw opcodes save

In the ordinary KOC1 input, 2,112 bytes are cryptographic fields, 6,586 are the redeem script, and 13 are entry selection and push framing. Hand assembly could target the cost of stack manipulation, branching, repeated slicing and argument handling. It would carry the same 2,112 bytes if it retained this protocol. The 480 executed native chain hashes would also remain.

A generous upper bound illustrates the room available. In a single, loop-free straight-line script using one native instruction per chain hash, the execution of 480 hashes already requires at least 480 instruction bytes. Even a fictitious verifier that spent zero bytes on every other operation could therefore save **at most 6,106 redeem-script bytes** from this implementation. Real verification must also parse the witness, check the digest and sums, authenticate the vault and enforce its outputs. This bound is deliberately loose.

The raw script family in [src/rawscript](../src/rawscript) measures it. The family re-implements the KOC1 and KOC2 covenants as hand-emitted txscripts with the same witness, the same checks and the same 480 executed chain hashes, and its tests run both families through the same engine on the same fixtures.

| Metric | Compiled | Raw | Raw share |
| --- | ---: | ---: | ---: |
| KOC1 redeem script | 6,586 B | 4,151 B | 63.0% |
| KOC1 full input script | 8,711 B | 6,332 B | 72.7% |
| KOC1 executed VM units | 178,511 | 136,045 | 76.2% |
| KOC2 vault redeem script | 7,073 B | 4,695 B | 66.4% |
| KOC2 receipt redeem script | 135 B | 122 B | 90.4% |

The raw figures include the hardening pass that brings the raw family to
the Argent checks plus one stricter rule: each signed witness field travels
exactly once and is duplicated inside the script (the transcript, link and
successor all consume the same bytes the signature covers), the pay path
carries the full `native_spend` requires with `min_receive > 0` and
`amount > 0`, the receipt terminates its covenant lineage, the digit sum
reduces per group and compares exactly 480, every proof word is width-
checked per lane (`OpSize == 32`, ~1 VM unit per lane), and the
signature-script length is pinned against non-minimal push re-encodings.
The stricter rule is raw-only: pay keeps the exact two-output shape at a
positive allowance and admits extra (sponsored or batched) outputs only at
zero allowance, where the value equation pins every sompi of the vault
input to its own outputs; the Argent contract keeps its documented
permissive shape.
Those checks account for the ~290 redeem bytes and ~2,200 VM units over
the pre-hardening raw figures; a single masked region compare covering
the same width property was measured at ~16,700 VM units and replaced.

Hand assembly saves 2,435 KOC1 redeem bytes, 37.0%, well inside the bound. The saving is choreography, not protocol. Argent's actor ABI keeps a typed virtual stack, so reading a non-top local costs an index push plus `OpPick` and rebinding costs `OpNip` or `OpRoll` plus `OpDrop`; 27% of the compiled KOC1 instructions are this shuffling, spread evenly across the script. The raw scripts park each value on the altstack once and pop it in reverse-fetch order, keep operands in place instead of re-copying them, fold each lane result in as it is produced, and derive repeated literals from values already on the stack. The `OpBlake3` hashes and the halving comparisons are identical in both families. Executed units fall by a similar factor because indexing cost scales with depth.

The family covers the KOC1 vault, the KOC2 receive modes and the KOC2 deposit Inbox, with full-transaction engine tests and known-answer oracles against the Rust reference. The same saving is reachable inside the Silverscript compiler instead of by hand: [Stack-slot allocator proposal](silverscript-stack-allocator.md).

## Reproduce

```sh
cargo run --locked
cargo run --locked -- --lamport
cargo test --lib rawscript -- --nocapture
```

The last command prints the raw-family table above from its size tests.

Measured with Rust 1.97.1, Argent commit `427df7f24b9f9a00dc7796f99930e2ee95c0c44b`, Silverscript 1.0.2, `kaspa-txscript` 2.2.0 and `kaspa-consensus-core` 2.1.0. Cargo.lock pins the published Rust packages. Local sibling Silverscript `5bad0f6` and Rusty Kaspa `68cf8a5` supplied additional implementation context. The executable links the versions in Cargo.lock.

The test suite exercises payment and rollover, independently verified OTS vectors, rejection of changes to the spend, serialized one-use reservations, and an OS-random wallet signing and assembling its transaction. The measurements exercise the real script engine with the declared per-input budget. Full-node submission, propagation, block inclusion and cryptographic audit are outside these results.
