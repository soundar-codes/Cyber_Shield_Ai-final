# Acquisition manifest • checkpoint 42

No private submissions or raw real messages accepted. No new validated conversational records. URL rows, SMS, emails, conversations, synthetic training material and audio are separate. Never open embedded URLs or run dataset-supplied programs. Commands below assume the activated Ubuntu environment described in UBUNTU.md.

## Real SMS • excluded pending privacy review

Mishra and Soni, [SMS phishing dataset v1](https://data.mendeley.com/datasets/f45bkkt8pr/1), CC BY 4.0. Publisher counts 5,971 total, 4,844 ham, 638 smishing and 489 spam. Raw OCR material from internet images may contain personal data. Language mix unverified. Ham and smishing require independent adjudication. Exclude spam from fraud targets. No archive import. Official metadata was successfully retrieved. Publisher SHA-256 for Dataset_5971.zip is 9bbf3188fdad81495d8e82825648b9b63b53fc86841a3d26c02629990b233cc3. This is a metadata observation, not verification of the archive bytes.

    curl -fsSL 'https://data.mendeley.com/public-api/datasets/f45bkkt8pr/files?folder_id=root&version=1' -o "$CS_DATA/sms-metadata.json"

Original archive reference for the rights reviewer only https://data.mendeley.com/public-files/datasets/f45bkkt8pr/files/edb361de-918d-469f-9106-e84823830665/file_downloaded . Request a pre-redacted authorized edition before training. Its digest must be recorded separately.

## Email • excluded

[MeAJOR](https://zenodo.org/records/18471483), approximately 108,685 reported email records, multilingual coverage unconfirmed, legitimate and malicious labels compiled across campaigns. Publisher record access remains unresolved. Secondary metadata indicates CC BY 4.0 and MD5 aa8f59e96787cbd696c0b650e5400dc9 for CSV. Neither is verified. Use the official record only. No direct import until provenance, source terms, raw email identifiers and labels are reviewed. Do not treat all spam as phishing.

## Indian scam and legitimate text

[Indian synthetic SMS](https://huggingface.co/datasets/Ridham115/indian-scam-sms-synthetic-audited) by Ridham115, CC BY 4.0 with provider restrictions, 1,580 synthetic safe/scam rows. English, Hindi, Hinglish and ta_en used for development only. No claim about native Tamil. All exact files, revisions and SHA-256 values appear in ml/lab/sources.json. Run python ml/lab/acquire.py "$CS_DATA" text then python ml/lab/compare_text.py "$CS_DATA". Training covers the earlier generator split only. [BSIS](https://huggingface.co/datasets/harshcasper/bsis) simulations and [Seerie](https://huggingface.co/datasets/seerror-technologies/seerie-dataset) assistant conversations are excluded from real-world counts. No bulk acquisition, terms or label equivalence verified. No accepted real recruitment, financial, police impersonation or multilingual chat corpus. Avoid private chats even with publicly shared screenshots.

## URL and audio

See DATASET_REPORT.md and VOSK-NOTICE.md. Use pinned urls and speech modes in UBUNTU.md. Never browse downloaded URLs. No real audio acquired. No raw corpora are distributed in the checkpoint.

## Intake gate

Run python ml/lab/intake.py "$CS_DATA/reviewed.jsonl" locally on a single channel of pre-redacted, rights-cleared records. The validator returns aggregate counts only. See tests/intake.py for schema. Every row needs text, reviewed, language_verified and rights_verified true, license, source, source_sha256, split (train/cal/val/test), channel (sms/email/conversation), locale (en/ta/hi/tanglish/hinglish), label (routine/fraud), campaign, template, semantic_cluster and domain_group (registrable-domain group or absent). Never use names, phone numbers or contact identifiers as group IDs. Assign all related groups to one partition before intake. Both classes required in every partition. Exact duplicates collapse. Conflicting labels or cross-partition groups block the batch. Use independently reviewed cluster assignments. Automatic normalization, script checks and digit masking cannot prove anonymization, semantic identity, regional language or licensing. External reviewers must ensure no retired data, hidden PII or simulator content. No auto-promotion.
