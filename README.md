# Lot Sample Audit

**Freeze the lot before the draw. Keep unknowns unknown.**

An offline, dependency-free Python CLI for reproducible finite-lot quality inspection. Initiated by gagezhang. A useful tool for dataset acceptance, file deliveries, and other finite rosters with a binary defect definition.

## Why

Ten clean demo items do not establish the quality of a 4,000-item lot. Even if ten items were actually sampled uniformly, a 5%-defective lot would produce zero detected defects about 60% of the time under perfect detection. Duplicate IDs, post-selection replacements, and undisclosed unresolved checks can invalidate the result.

Lot Sample Audit connects four receipts:

1. A canonical roster of opaque unit IDs and byte-content SHA-256 values, plus a frozen defect definition (criteria file hash), n, acceptance count c and significance level.
2. A deterministic, independently reproducible draw, bound to the plan commitment and an external seed.
3. A record of independent inspection outcomes for the selected IDs, with matching observed payload hashes. Missing/unknown stays indeterminate.
4. A commercial inspection-rule decision and a separate exact one-sided finite-population upper defect count.

It checks internal consistency; it **does not prove** original source, ownership, completeness, unique underlying objects, event timestamps, independently chosen randomness, or the correctness of inspector labels.

## Quick start

Python 3.10+; no dependencies. Optional Node 18+ for the independent draw replay.

```sh
python lotsample.py size 4000 200 --max-defects 0 --alpha 0.05
# minimum_sample_size = 58
python lotsample.py freeze roster.csv --lot-id synthetic-v1 --criteria criteria.txt \
  --sample-size 4 --max-defects 0 > plan.json
```

The roster CSV header is exactly `unit_id,sha256`; IDs are case-sensitive opaque ASCII IDs (up to 128 characters). Payload hashes refer to a declared byte representation, e.g. each immutable archive. Hash the actual content independently. For multi-file units, define and freeze a canonical representation outside this tool. Duplicate IDs always fail; duplicate byte hashes fail by default. If distinct legitimate units can have identical bytes, `--duplicate-policy allow` retains each unit and reports duplicate hash groups. Different bytes do not establish distinct underlying CAD geometry or distinct rights.

Retain and share the returned `plan_sha256` through a trusted, dated channel **before** choosing an unpredictable seed, ideally from an independent reviewer/externally recorded random source. Separately retain the criteria bytes. Do not let the inspected party choose or search seeds, swap units, stop at a favorable result, or redraw after seeing outcomes. The CLI cannot verify the chronology or trustworthiness of these external records. Do not put sensitive file names or contents in public receipts.

```sh
# Synthetic demo only; never reuse a published example seed for a real inspection.
COMMIT=0c390fe8818c0ab34e81071578e6f0da8008489412530e8a8342b59e3351d0ae
SEED=abababababababababababababababababababababababababababababababab
python lotsample.py draw plan.json --commitment "$COMMIT" --seed "$SEED" > draw.json
node verify_draw.mjs plan.json draw.json
# Inspect those exact payloads under the frozen criteria. Example labels are fictional.
python lotsample.py assess plan.json --commitment "$COMMIT" --seed "$SEED" \
  draw.json example-results.json
```

Results envelope: `draw_sha256`, `criteria_sha256`, and `observations` (array). Each observation has exactly `unit_id`, `observed_sha256`, and `status` (`pass`, `fail`, `unknown`). Independently hash bytes actually inspected. Unknown, absent or mismatched evidence never becomes a pass. The tool has no way to establish that an externally supplied hash or status is truthful; keep inspection evidence separately. Duplicate/off-sample rows, changed plan, changed draw, changed criteria or mismatched payload hash fail closed. Assess exit 0 = complete sampled labels satisfy c; 1 = complete labels exceed c; 2 = indeterminate or invalid receipt. Indeterminate never reports an upper confidence bound (even if known defects already exceed c; a human may separately reject). Other commands return 0 on success, 2 on error.

## Statistics, not a guarantee

With N frozen eligible units, D truly defective, n simple random draws without replacement and c allowed defects, the acceptance probability is exactly

    P_D(X <= c) = sum_x C(D,x) C(N-D,n-x) / C(N,n).

`size` finds the smallest n such that this probability is no greater than alpha at the specified D. The test is monotone in D. `assess` separately returns the largest integer D whose lower-tail probability at the observed count x exceeds alpha. Under a genuinely representative random draw with stable binary labels and perfect classification, that inverted bound has at least 1-alpha repeated-sampling coverage. It is not the probability that a particular lot has fewer defects.

| N | Named D | c | alpha | Minimum n |
|---:|---:|---:|---:|---:|
| 4000 | 400 (10%) | 0 | .05 | 29 |
| 4000 | 200 (5%) | 0 | .05 | 58 |
| 4000 | 80 (2%) | 0 | .05 | 146 |
| 4000 | 40 (1%) | 0 | .05 | 288 |

With 58 clean inspected units, the exact one-sided 95% upper count is 199 of 4,000 (4.975%), conditional on those assumptions. With a lot of 8 and 4 clean checks, the upper count is 3, even though the commercial rule accepts. Commercial acceptance does not certify the entire lot or satisfy other supplier, licensing or critical-defect requirements. Choose criteria and separate hard vetoes before sampling. For stratified, cluster, repeated, or adaptive sampling, this simple-random-sample inference does not apply. A reworked lot requires a new versioned roster and a new declared plan, not replacing a failed sample.

See [NIST on acceptance sampling](https://www.itl.nist.gov/div898/handbook/pmc/section2/pmc211.htm) and [single sample plans](https://www.itl.nist.gov/div898/software/dataplot/refman1/auxillar/singsamp.htm). These standard statistical methods are not a new theorem; the contribution is the small receipt-bound practical workflow.

## Draw protocol

The plan hash is SHA-256 of ASCII JSON with sorted object keys, no insignificant whitespace and roster sorted by ID. A v1 HMAC-SHA256 stream uses a 256-bit externally supplied seed as key, domain bytes `lot-sample-audit/v1` + NUL + raw 32-byte plan digest, then a 16-byte big-endian counter starting at zero. Each word is converted to an unsigned integer; discard words at or above 2^256 - (2^256 mod m), where m is remaining population. Swap the chosen index forward (partial Fisher-Yates), never sample with replacement. This eliminates modulo bias for independent uniform words. The actual HMAC stream is pseudorandom, not information-theoretically uniform over every possible subset, and the seed source remains a trust assumption. Node's independent replay uses the shrinking remaining pool. This is not a cryptographic signature, externally timestamped commitment service, or security audit.

## Verify

```sh
python -B -m unittest -v test_lotsample.py
node verify_draw.mjs example-plan.json example-draw.json
python -B verify_large.py
```

Ten tests cover 1,980 exact CDF comparisons against direct subset enumeration, 330 finite-population confidence coverage checks, exhaustive small-lot inversion and sample sizes, census, canonical roster, duplicate bytes, seed/draw/criteria substitution, payload mismatch, missing/unknown, and the CLI's complete accept/reject/indeterminate paths. The recorded example is fully synthetic. The independent JS replay also matched a generated 4,000-unit, 58-draw fixture. No customer data or package contents are distributed. Arithmetic uses exact integer/rational operations; extreme million-unit computations can be expensive. No live inspection or third-party security review is claimed.

MIT license.

