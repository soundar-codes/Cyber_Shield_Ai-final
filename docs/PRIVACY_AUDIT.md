# Development inventory and retention

| Surface | Purpose / field | Permission | Destination / lifetime |
|---|---|---|---|
| Popup | Single eligible selection, up to 2048 UTF-16 units | activeTab and scripting after action | Local variables only, fixed reason until clear/close |
| Android | Incoming direction | Optional role and system binding permission | Callback only, no persistence intended |
| Admin report | Benchmark totals and timing | Local file | Git history, no end-user data |
| Staging status | Admin ticket, role, tenant, MFA decision | Private service bindings required | No live endpoint. Audit action and role only, retention unresolved |
| Indicator verifier | Manifest and digest list | Test input only | Memory during test |
| Training | Synthetic examples and public repository fixtures | Offline files | Versioned for reproducibility |

Client outbound allowlist empty. No consent flow, cookies, metrics queue, crash reporter or sync API in pilot. Provider IP processing must be reviewed before any hosted use. Browser selection can include sensitive data or deceptive CSS. No guarantee of memory erasure. Inspect DOM behavior, headers, query strings, caches, browser profiles, OS backups, crash reporting, old storage migration and telemetry transitions independently. See audits/DATAFLOW.md, TEST_REPORT.md and privacy-policy.md.

0.2 adds sidePanel for the same manual scanner and a local options page with built-in examples and transient display preference. Clear result or close panel before sharing a screen. No scan history. URL research downloads a public corpus separately from users. No dataset URL is visited. Staging consent tests use synthetic counts only.

0.3 panel • No new manifest permissions. Explicit inspect then start for the current document after temporary toolbar activeTab grant. Top-level HTTPS only. The open panel checks that the same tab is active before each read, targets a document ID and discards state on stop. MutationObserver invalidates weak element references only. At most 48 viewport probes and eight eligible 1024-unit text nodes per cycle, spaced by 1100 ms. Visible text transits Chrome's local scripting API into the extension panel, no network or history. Five fixed explanations and counts during session only. Dormant observer times out within five seconds of last invocation subject to browser scheduling. Long paragraphs, occlusions, sparse text, nested spans, CSS-only changes, internal scrollers and unrecognized layouts can be missed. Page-provided DOM cannot guarantee confidentiality. A visible secret may itself appear in ordinary text. No authentication fields queried. Synthetic lab only.

## Checkpoint 36

[Current evidence and unresolved gates](CHECKPOINT.md) supersede earlier status. Release remains blocked.

## Checkpoint 42

See [development results and open gates](RESULTS42.md), [acquisition decisions](INTAKE.md) and [local commands](UBUNTU.md). Release remains blocked.

## Development 45

[Current functionality and open gates](automatic/ACCEPTANCE.md) supersede historical descriptions. Production remains blocked.
