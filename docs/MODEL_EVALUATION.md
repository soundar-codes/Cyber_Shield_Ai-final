# M1 • synthetic diagnostic, no release inference

Run python ml/baseline.py from a checkout containing f100e53 with Node 24 and ml/requirements.txt. See baseline.json for actual versions, hashes, peak process RSS in KiB, estimated serialized bytes, case errors and per-class metrics. Rows actual, columns predicted in safe, suspicious, scam, uncertain order. Undefined metrics use zero. No model file loaded. Reconstructed the 200-tree balanced forest with seed 42 and one CPU job, default min split 2 and leaf 1. Apply legacy 0.6 combined gate plus argmax. Deployed weights unavailable.

| Path | Exact correct /39 | Benign warnings /17 | Scam cases warned /16 | Strict scam recall | p95 ms |
|---|---:|---:|---:|---:|---:|
|Instant|17|6|8|6/16|0.020|
|Fallback|10|8|4|1/16|0.033|
|Reconstructed forest|19|1|3|3/16|12.50|

Warning includes suspicious or scam. Three ambiguous examples defaulted to safe in each path. Keyword collisions include negated OTP guidance, classroom short links and discussion of scams. Spelling, zero-width separators, paraphrases and unfamiliar scripts defeat literal cues. Training skew toward organization labels leaves refund, extortion and romance cases uncovered. Exact underlying causes for forest errors need attribution experiments. Paths measured separately, not merged into an end-to-end estimate. Times are p50/95/99 per call in the JSON, 30 passes in Node, five in Python including vectorization. Shared Linux runner, no network or browser time. Small denominators, no independent calibration, no power evidence.

## M2 development model
python ml/pilot.py builds a 9,663-byte packaged ES module with SHA-256 0f2a56743d032ab38f43070c69a8bea410f027648a5d3cf3fed7ad7a0fd579cb. Binary count-vector unigrams and bigrams, logistic regression, liblinear seed 42. The margin only contextualizes uncertain results. Rule-based cues drive warnings. No SCAM or numerical confidence. This is a portability experiment, not ONNX or calibrated classification. Seven JS margin vectors agree within 1e-10 for the tested tokenizer inputs. Python and JS Unicode case handling may differ elsewhere.

Before/after reports local-before.json and local.json count the same 39 fixtures. Changes after inspection addressed indirect negation, paired executable/antivirus instructions and account threats with a link. These are development data now. Abstentions must never count as correct safe classifications. The remaining missed scams include four non-English/code-switched examples. No production conclusions.

URL lab • docs/url.json rows actual and columns predicted [legitimate, phishing]. Validation selects histogram boosting over scaled logistic regression by macro F1 at 0.5. Test precision 3732/3917, recall 3732/6196, FPR 185/13064. Weak recall, source bias and missing temporal/external validation block deployment. Research JS consumes nine precomputed counts only. No browser parser parity, ONNX or mobile validation.

## New external benchmark
The old test is retired to diagnostic use. PhiUSIIL all 134850 legitimate rows use HTTPS, www and empty/root paths. 2410 of 2464 misses are HTTP www roots. Scheme, www and path could teach acquisition bias. Compare only registrable domains and domain shape. 157364 train. Split original validation in order into three slices for logistic score calibration/stacking, positive F1 threshold fitting and macro F1 candidate selection. Ordering and corpus skew are limitations. See comparison.json for per-model results, Brier and average precision. Char LR wins. Single external read after selection, 441 TP, 701 FN, 149 FP, 1052 TN. Domain overlap excluded, campaign independence unverified. The old 60.23% and new 38.62% recall use different tests and cannot measure improvement. Retire this external test for future tuning. Reject deployment and export. The existing on-device uncertainty path remains unchanged.

## Checkpoint 36

[Current evidence and unresolved gates](CHECKPOINT.md) supersede earlier status. Release remains blocked.

## Checkpoint 42

See [development results and open gates](RESULTS42.md), [acquisition decisions](INTAKE.md) and [local commands](UBUNTU.md). Release remains blocked.
