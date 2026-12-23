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
