# Data custody
M1 reproduces only the 122 authored examples embedded in train_enhanced_model.py at f100e53. 44 safe, 22 suspicious, 56 scam. Source dates and external rights unverified. Internal diagnostic only. No CSV, feedback, live links or private data ingestion. 39 new synthetic fixtures authored December 2026 for internal regression. Each row encodes expected action, scenario and synthetic text. Benign examples represent notifications and education, suspicious examples lack confirmation, actionable coercion or disclosure examples represent scams, fragments lack context. Language examples unadjudicated. Exact normalized overlap check passed. No campaign, near-duplicate, temporal or source independence claim. Never tune against these as a final benchmark.

Before scale-up record source, acquisition time, license, de-identification, annotator disagreement, campaign IDs and hashes. Quarantine malformed and contradictory records. Group by source/template and campaign before time split, manually inspect nearest neighbors across partitions, lock future test separately. No donation.
M2 pilot source is authored here, December 2026. 20 routine and 20 request examples labeled by construction in separate lists. No real identities. No external redistribution rights asserted. Golden vectors test arithmetic only.

UCI SMS Spam Collection (https://archive.ics.uci.edu/dataset/228/sms+spam+collection) lists CC BY 4.0. This does not resolve PII, participant rights, Indian language coverage or the mismatch between spam and fraud. No import. Require documented rights and minimization review before considering this or third-party feeds.

## URL research, 23 December 2026
Arvind Prasad and Shalini Chandra, PhiUSIIL Phishing URL (Website), UCI, donated March 2024. https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+website • CC BY 4.0 https://creativecommons.org/licenses/by/4.0/ . Derived structural counts and model, no raw data redistributed. Source labels inverted for phishing positive. No visits or title use. Input dates, adjudication and campaigns unavailable. Only one source. First accepted row per registrable domain (Debian 13 libpsl), conflicts excluded. SHA-256 domain partition. Similar campaigns across domains possible. 195726 groups are neither individually validated nor message examples. Raw archive may contain identifiers. Use temporary private space and delete after processing.

    tmp=$(mktemp)
    curl -fsS https://archive.ics.uci.edu/static/public/967/data.csv -o "$tmp"
    OMP_NUM_THREADS=2 OPENBLAS_NUM_THREADS=1 python ml/url_lab.py "$tmp"
    rm "$tmp"
    node tests/url.mjs
