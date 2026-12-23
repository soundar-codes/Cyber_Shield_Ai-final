# M1 • synthetic diagnostic, no release inference

Run python ml/baseline.py from a checkout containing f100e53 with Node 24 and ml/requirements.txt. See baseline.json for actual versions, hashes, peak process RSS in KiB, estimated serialized bytes, case errors and per-class metrics. Rows actual, columns predicted in safe, suspicious, scam, uncertain order. Undefined metrics use zero. No model file loaded. Reconstructed the 200-tree balanced forest with seed 42 and one CPU job, default min split 2 and leaf 1. Apply legacy 0.6 combined gate plus argmax. Deployed weights unavailable.

| Path | Exact correct /39 | Benign warnings /17 | Scam cases warned /16 | Strict scam recall | p95 ms |
|---|---:|---:|---:|---:|---:|
|Instant|17|6|8|6/16|0.020|
|Fallback|10|8|4|1/16|0.033|
|Reconstructed forest|19|1|3|3/16|12.50|

Warning includes suspicious or scam. Three ambiguous examples defaulted to safe in each path. Keyword collisions include negated OTP guidance, classroom short links and discussion of scams. Spelling, zero-width separators, paraphrases and unfamiliar scripts defeat literal cues. Training skew toward organization labels leaves refund, extortion and romance cases uncovered. Exact underlying causes for forest errors need attribution experiments. Paths measured separately, not merged into an end-to-end estimate. Times are p50/95/99 per call in the JSON, 30 passes in Node, five in Python including vectorization. Shared Linux runner, no network or browser time. Small denominators, no independent calibration, no power evidence.
