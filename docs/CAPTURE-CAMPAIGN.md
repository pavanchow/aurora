# Four-trial physical capture protocol

The [campaign checker](../scripts/check-capture-campaign.py) verifies a set of
records offline. Only [synthetic fixtures](../scripts/test-capture-campaign.py)
have run. The [hardware requirements](PLATFORM-EVIDENCE.md#independent-observation-and-power-interruption)
remain open. A rail monitor, independent pre-reset DRAM acquisition, observable
wipe boundaries and a controlled power switch are still required.

## Before acquisition

Use Python 3.11 or newer. Record a fixture profile with the board and reader,
physical memory map, rails being cut, voltage thresholds, temperature range,
sampling procedure and clock calibration. Keep the profile and the following
inputs with the independent observer.

Create a layout JSON file with exactly these fields.

| Field | Predeclared value |
| --- | --- |
| `profile` | Lowercase SHA-256 of the fixture profile |
| `ranges` | One to 128 disjoint, ascending physical byte ranges `[start, end)`, page aligned |
| `immediate_ns` | Maximum delay from wipe completion to the no-cut read |
| `after_ns` | Maximum delay from wipe completion to measured power loss for cut-after |
| `read_ns` | Maximum delay from measured power loss to read for each cut trial |
| `skew_ns` | Maximum spread among the three cut read delays, strictly below `read_ns` |

Merge adjacent ranges before generating the plan. Each range has its own
scanner, so every contiguous span must be in one file to detect markers
crossing page or buffer boundaries. Unlisted gaps have no coverage.

All timing bounds are nonnegative integer nanoseconds. Only the skew may be zero.
Run the following with a fresh destination and protect the resulting plan
independently of the guest and the capture directory.

```sh
python3 scripts/check-capture-campaign.py prepare diagnostic.img layout.json > plan.json
```

The plan pins the image SHA-256 and four independently generated 32-byte
markers, each encoded as lowercase hex. Use it once. The checker rejects
duplicates within a plan. It cannot detect reuse across separate campaigns.

## Acquisition files

Use a separate boot per phase. The required phase names are `immediate`,
`cut-before`, `cut-during` and `cut-after`. In each boot seed **every**
declared range with the same binary marker for that phase. Keep each
marker wholly within one range. Latch the ranges together on each read.
Preserve a dedicated directory of regular, independent files.

| File | Content |
| --- | --- |
| `PHASE.trace` | Original nonempty external event and rail trace, distinct per phase |
| `PHASE-INDEX.pre` | Exact raw pre-wipe range in ascending address order |
| `PHASE-INDEX.post` | Same range at the read event before firmware can overwrite it |
| `PHASE.json` | One trial record covering all ranges |

Replace `PHASE` with a phase name and `INDEX` with the zero-based decimal
range index, for example `cut-before-0.pre`. Keep extra files outside the
directory. The trial object has exactly seven fields.

- `phase`, `image` and `profile` match the phase name and planned hashes.
- `canary` matches that phase's planned marker.
- `trace` is the SHA-256 of the original trace bytes.
- `events` uses the [ordered events](PLATFORM-EVIDENCE.md#independent-observation-and-power-interruption)
  for that phase, in strictly increasing nanoseconds on the observer clock.
  Power loss means the measured rail transition. Record the switch command
  separately in the trace. The read event is when the snapshot is fixed.
- `captures` contains one object per range in plan order, each with `range`
  and `digests`. The latter is the two-element array of pre and post SHA-256
  strings, respectively.

## Verification and limits

```sh
python3 scripts/check-capture-campaign.py verify diagnostic.img plan.json captures
python3 scripts/test-capture-campaign.py
```

The checker applies the [single-range rules](../scripts/platform_evidence.py)
to every range. It requires the marker before every trial and after every
cut-before control. Immediate and cut-after reads must have zero hits.
An interrupted wipe always has **no completion verdict**, even with zero
hits. A second digest-checked scan rejects contamination by another phase's
marker. Any failed check withholds the entire summary.

The retention control delay must equal or exceed both other cut delays,
within the allowed spread. A cut-during record must show power loss after
entry and earlier than the shorter of the two measured uninterrupted wipe
durations relative to entry. The latter check tests plausibility only.

An operator must review the raw traces against the event records, verify the
actual fixture, thermal conditions, power loss, readout timing and loaded
image, and establish the completeness of the planned ranges. The hashes
bind files to records. They cannot authenticate sensor readings or prove
a capture occurred. A consistent campaign speaks only to exact marker
matches in the supplied bytes.
