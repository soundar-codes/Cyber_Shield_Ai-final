# CyberShield 42 • engineering evidence

Release blocked. No new independent benchmark was available. Do not substitute the following development scores for deployment performance. This checkpoint extends dea682e on feat/cybershield-ecosystem. Source files, tests, exclusions and commands are in this archive. No GitHub writes or deployment.

## URL error analysis and paired comparison

The frozen procedure reproduced the prior confusion matrix before one descriptive audit of all 2,754 misses. Of those misses, 1,024 had at least one nonempty path, 1,036 a query and 867 a subdomain. Counts overlap. A query appeared in 37.6% of misses versus 21.1% of hits. Hyphens occurred in 16.6% of misses versus 45.6% of hits. Domain-only features discard contextual information and the model appears sensitive to naming conventions. These associations alone cannot establish causality. See lab/retired-audit.json. Never use this set for another independent result.

Using Pirocheto and PhreshPhish training shards only, a paired comparison used 13,738 training groups, 1,744 calibration groups and 1,806 validation groups. We excluded known PhiUSIIL and previous Pirocheto test domains. One representative per numeric domain template was retained. Both arms used logistic calibration, the same split and 0.5 threshold. Extra features included host structure, IDNA and mixed script indicators, paths and query shape. No URL was followed.

|Validation model|TN|FP|FN|TP|Precision|Recall|FPR|Macro F1|
|---|---:|---:|---:|---:|---:|---:|---:|---:|
|Domain characters|902|107|232|565|84.08%|70.89%|10.60%|80.55%|
|With structural features|900|109|155|642|85.49%|80.55%|10.80%|85.08%|

The hybrid added 77 true detections at a cost of two additional false alarms in aggregate. Hybrid recall was 58.01% on Pirocheto and 87.18% on PhreshPhish. Source dependence remains substantial. Targets missed. No deployment. Full confusable matching, verified brand ownership and a local intelligence feed are outstanding. See lab/paired-url.json.

## Text diagnosis and new fitting

The archived synthetic DistilBERT result included 38 false alarms among 67 ordinary OTP-topic examples, 30 of 62 electricity examples and 45 of 58 ordinary Hindi examples. These categories overlap. Topic shift and limited language coverage are plausible explanations. The earlier English encoder and small artificial sample do not establish contextual generalization.

We fitted six balanced logistic variants on 316 synthetic development rows, with 62 calibration and 115 validation rows. The semantic branch mean-pools frozen multilingual MiniLM features. Out-of-fold character predictions identified 12 hard negatives. Doubling their weight lowered character validation macro F1 from 86.95% to 86.09%. Semantic-only macro F1 was 41.54%, rising to 50.19% with weighting. Hybrid scores were 68.41% and 70.21%. No further use of the generator test labels for selection. The validation set is small and topic-specific. Calibration scores and abstention counts are diagnostics only. No new transformer fine-tune, distillation or production four-way threshold selection. The updated notebook is executable code with epoch recovery. A hosted end-to-end run remains unverified.

### Character model • synthetic development only

|Locale|n|TN FP FN TP|Precision|Recall|FPR|Macro F1|Recall 95% Wilson interval|
|---|---:|---|---:|---:|---:|---:|---|
|en|29|9 0 5 15|100.00%|75.00%|0.00%|81.99%|53.13% to 88.81%|
|hi|11|10 1 0 0|0.00%|—|9.09%|—|—|
|hinglish|60|27 2 4 27|93.10%|87.10%|6.90%|90.00%|71.15% to 94.87%|
|ta_en|15|5 1 2 7|87.50%|77.78%|16.67%|79.64%|45.26% to 93.68%|

Hindi has no positive examples here. Native Tamil is absent. ta_en is a source tag, not independent verification of Tanglish. Wilson intervals assume independent rows and do not account for template correlation. Do not claim language readiness. No new validated real messages. Review INTAKE.md.

## Compact browser optimization

Existing MiniLM pilot, Chromium 131 renderer, CPU WASM with local loopback assets followed by offline inference. Eight tokenizer vectors, four rounds. Incremental memory subtracts the pre-setup child RSS sum from its sampled peak. Shared pages can be counted more than once. Cold load excludes browser startup. See lab/compact-*.json.

|Graph|Bytes|Load ms|Warm p95 ms|Incremental RSS MB|Total RSS MB|Maximum browser versus native same-graph error|
|---|---:|---:|---:|---:|---:|---:|
|FP32|90,969,937|794.3|98.6|554.6|1004.3|2.98e-8|
|Dynamic INT8|23,016,285|840.6|70.5|323.2|773.1|4.32e-5|

Both matched native same-graph scores within 0.0001 and had zero decision flips versus FP32 at 0.5 on the eight probes. But native quantization changed FP32 scores by up to 0.001050. This exceeds strict cross-precision tolerance. The compact model also failed memory and quality gates. No production integration, WebGPU, QAT or static quantization claim.

## Privacy and security review

All 13 synthetic adapter fixtures passed against the extracted ZIP. Access remains activeTab only. New exclusions cover private markers and token-like selections. Visibility updates, nested edits and navigation tests are synthetic. No authorized live sessions tested. A token filter cannot guarantee detection of all secrets. Dashboard status reflects configured behavior only. No independent privacy certification.

Ubuntu preflight passed manifest, renderer, layout, update and admin fixtures. Installed Chromium verification was intentionally skipped on this restricted host. No background worker exists. The local runner creates temporary profiles, tests a pristine extension plus a copy with fixture-only permission, scans browser netlog and profile bytes for synthetic markers and emits aggregate JSON and Markdown. Missing coverage remains unverified. It cannot prove absence of encoded leaks, OS-level crash reports or actions from real toolbar gestures. Use a disconnected disposable VM. No real data.

Staging SQL enforces different active analyst and reviewer roles, increasing version and non-regressing approval time. Tested across two SQLite connections. It does not authenticate a human, verify signatures by itself or publish anything. Server-side authentication, MFA enrollment, signoff binding to the verified manifest, distributed enforcement and recovery still need integration. No telemetry. No hosting provisioned. For planning only, Cloudflare D1 Workers Free currently lists 5 million rows read and 100,000 rows written daily at zero base cost within free limits. This excludes identity, key management and other costs. Verify https://developers.cloudflare.com/d1/platform/pricing/ before provisioning.

## Android

Opt-in local synthetic WAV lab only. Three English phrase families can display transient guidance about disclosure, recruitment fees or arrest pressure. No transcript storage code, caller verdict, blocking or microphone. Grammar is narrow and ASR segmentation can remove negation. Five JVM tests passed. No device, speech accuracy, power or battery certification. Prior 46.88% WER was a six-clip host smoke test. No new speech benchmark, multilingual ASR or whisper.cpp claim. See UBUNTU.md for emulator and spare-device commands.

Gradle assembleDebug, lintDebug and testDebugUnitTest succeeded. Five tests, zero errors or failures. Lint reported three version warnings for Android Gradle plugin, Compose BOM and Activity Compose. Version 0.4-lab (4) passed APK v2 signature verification. Compiled manifest includes only the package-scoped dynamic receiver permission. No installation or emulator operation was performed. Debug APK SHA-256 is recorded in lab/apk42.txt.

The archive includes research-only NPZ arrays under weights. Files ending in 1 use ordinary balanced training. Files ending in 2 double hard-negative weights. Reconstruct preprocessing exactly as in ml/lab/compare_text.py with the pinned public encoder. Numeric coefficients are not client assets. Screenshots in screens05 use Chromium renderer pages with fixture bindings. No Android device screenshots.
