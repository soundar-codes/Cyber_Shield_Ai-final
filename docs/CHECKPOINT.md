# CyberShield 36 • private engineering results

Release blocked. This report supersedes historical status summaries. Branch feat/cybershield-ecosystem retains checkpoint 26. See docs/UBUNTU.md for commands. Generated data and base models stay outside Git. Only synthetic inputs are approved for client tests.

## What changed in URL evaluation

The previous split allowed corpus-specific differences in benign and malicious URL structure to predict the label. A bare domain and a complete URL give very different opportunities to learn path length and separators. Normalizing to a domain reduces this shortcut but also discards evidence on compromised legitimate hosts. Source-specific validation in docs/lab/domain-result.json shows residual variation. The experiment cannot attribute individual errors causally.

We mixed 152,763 earlier PhiUSIIL groups, 3,976 additional Pirocheto groups and 13,307 PhreshPhish groups. Character TF-IDF and source/class weighted logistic regression used 135,763 training groups, 17,024 calibration and 17,259 validation. We excluded previous test domains and grouped numeric templates. The new PhreshPhish test subset retained 15,161 groups from 25,651 rows. TN 5,992, FP 296, FN 2,754, TP 6,119. Precision 95.39%, recall 68.96%, false-positive rate 4.71%, macro F1 79.88%. The source also contributes training examples. Campaign separation is incomplete. These results cannot establish a gain over the earlier external test. Freeze all observed tests. Require a fresh provider and later time window before release.

## Text experiment

Three CPU epochs per encoder, fine-tuning the final block and classification head. Calibration and validation were separate. Of 1,580 synthetic SMS rows, 316 were used for training, 62 for calibration, 115 for validation and 700 for a held-out generator. Generator and template separation only approximate campaign isolation. No validated real conversations added.

|Candidate|Validation macro F1|Warm CPU p95|
|---|---:|---:|
|MiniLM|32.35%|25.10 ms|
|DistilBERT|58.62%|80.91 ms|
|Multilingual MiniLM|33.76%|227.65 ms|

Only the validation winner was scored on the held-out generator. DistilBERT produced 205 TN, 138 FP, 68 FN and 289 TP. Precision 67.68%, recall 80.95%, FPR 40.23%, macro F1 70.14%. Synthetic macro F1 by language was 66.69% English (153), 55.28% Hindi (126) and 73.48% Hinglish (421). It warned on 45 of 58 ordinary Hindi samples. No reliable Tamil or Tanglish result. These weak labels cannot establish real fraud detection. Preserve uncertainty and reject deployment of all candidates. ModernBERT and XLM-R were not benchmarked. The notebook embeds the scripts. Individual stages ran locally. Hosted notebook execution and independent real-world evaluation remain outstanding.

## Local runtime and privacy

Chromium 131 renderer with loopback assets and offline inference, eight synthetic vectors. FP32 WASM matched tokenization and scores within 0.0001. INT8 maximum score difference 0.012394 failed. Load times were 2421.8 and 556.5 ms, warm p95 349.8 and 196.8 ms respectively. Sampled aggregate child RSS reached about 1491 and 803 MB. See docs/lab/browser-*.json for CPU and size. No WebGPU or installed-runtime claim. Neither model entered a client.

All 13 layout fixtures passed from the extracted extension. Nested message handling and SPA invalidation are covered. Screenshots show renderer pages with test bindings where needed. No live service verification. No persistent background worker or host grants in this package. Full Chromium failed before startup on process singleton socket permissions. Installed network, restart, crash, storage and all-context canary verification remain open. Run tests/ubuntu-browser.sh offline and inspect the actual toolbar and side panel manually. Never upload profiles or logs.

## Android and administration

Clean debug build, three JVM tests, lint and signature checks completed. The APK requests neither Internet nor microphone. Imported local PCM WAV only, standard 44-byte header, 16 kHz mono 16-bit, whole 20 ms frames up to 30 seconds. Consent and cancellation required. Vosk Indian English smoke test on the host had 15 word errors across 32 words in six synthesized clips. No device testing, battery results, transcript scam classifier, verified caller intelligence, automatic blocking or cellular interception. Use a disposable emulator.

SQL staging tests covered role revocation, nonce replay, audit fields and quotas across connections. Signed tickets check an MFA claim. Production identity provider enrollment, distributed enforcement, key custody, publication and rollback integration remain unverified. Telemetry stays off. The automated release gate still blocks six groups.
