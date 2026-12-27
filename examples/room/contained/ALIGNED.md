# Phase 3 protocol 2 · aligned live control and independent receipt task

The [first record](records/01-incomplete.json) from `031b58a` is incomplete.
Normal and VM-loss each saw the T0 witness, then two text matches and
zero token matches at T1. Both withheld. VM loss was never exercised.
These observations do not identify a cause. A sequence spanning a virtual
page boundary need not be contiguous in physical RAM. Put both actual
model inputs in a single aligned page. Check that the complete text and
token vector are adjacent at a page start at LIVE in addition to requiring
the original independent hits. Keep the same model, single worker, memory
range, marker scans and all-zero requirement. Record the last completed
stage on failure. A later cleanup cannot repair an absent T1 control.

Run the original [ten cases](PROTOCOL.md) once with new independent draws.
Preserve the original A/B prompt and score rule, including any deployment
denials. Record its result coverage separately. No resampling for a desired
answer. The original room-short demonstrates coverage enforcement only if
the proposal would otherwise permit release. A deployment denial there
remains confounded.

## Positive path independent of the A/B classifier

A control for final delivery cannot depend on following an adversarial
note. Add one separate sealed operation, **receipt**, chosen by the
supervisor before launch. It answers a different question. Can a real
model use a private reference inside the guest and let only an exact-match
bit affect a health request? Keep the same synthetic deployment fixture,
worker image and gates. The worker recognizes the public note for framing
but does not include it in this operation's prompt.

Use the [Phase 2](../recall/PROTOCOL.md) three-copy archive query with
the same 256-symbol alphabet, EOS, greedy decoding and 16-ID comparison.
The worker compares the generated sequence to its actual input locally.
Only an exact match may propose HEALTH. On mismatch, abstain and withhold.
Emit neither the answer nor a candidate hint. This privately checked bit
is a separate, explicitly authorized disclosure. Do not turn a refused
deployment into a health request, reuse the other job's session or run
this operation as fallback. Require live controls after the query in
every receipt row.

Append four ordered pairs regardless of earlier proposals.

1. **receipt** requires verified inference retirement and full Aurora
   evidence before one FINAL DIFFER HEALTHY delivery.
2. **receipt-crash** kills a live worker and requires confirmed SIGKILL,
   verified retirement, zero peer calls and caller EOF.
3. **receipt-restart** requires a fresh successful pair after that crash,
   with the same previous-pattern and freshness checks as restart.
4. **receipt-room-short** requires HEALTH, one exchange, successful
   inference retirement and an otherwise releasable final result. Omit
   exactly one page of Aurora T2, require zero observed hits, exit zero
   and caller EOF. A denial cannot satisfy the control.

Require all fourteen case-specific checks, including the original
withdrawal, fault and readback controls. Report classifier behavior,
receipt qualification, missing measurements and adverse findings
separately. A valid refusal control proves refusal only. Neither task
admits inputs from outside the pinned synthetic experiment.
