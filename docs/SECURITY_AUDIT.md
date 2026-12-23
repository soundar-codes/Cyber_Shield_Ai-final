# Security disposition
See audits/BASELINE_AUDIT.md and audits/THREAT_MODEL.md. Do not enable existing credentials, mutate live services or automate publishing. Root legacy npm project is not a runtime dependency. Offline npm audit has no reliable current advisory evidence. Verify dependency hashes, SBOM, licenses, secret scanning, signed provenance, merged manifests and clean-room reproducibility before packaging. Validate Firestore rules in an emulator, confirm both actual project configurations and previous backups with the owner. Deny rules do not constrain Admin SDK credentials. No incident scope inferred from code.

If a leak is suspected, freeze distribution, preserve restricted evidence without copying communications, involve the owner and appropriate privacy counsel, rotate affected secrets under authorization and document notification decisions. Use a private security channel confirmed by the owner. Never put user records in public issues.

## Staging ticket verifier
infra/serverless/identity.js requires pinned P-256 ES256 signatures from a trusted MFA broker, strict ticket shape, issuer, audience, lab tenant, role, positive MFA assertion, <=60s lifetime and one-use nonce. tests/identity.mjs exercises real ephemeral signatures and mock private bindings including a simultaneous replay. The verifier cannot perform MFA itself. No broker, principal attribution, durable shared nonce service, global rate limiter or provider retention controls have been provisioned. No administrator write access implemented. Local fixed window is an instance budget only. Never expose the staging implementation publicly.

## Staging follow-up
stage.js adds a server-side role lookup for signed random admin subject references. Two connections to a temporary SQLite file exercise atomic nonce claims, revocation, quota across connections and one allowlisted role-only audit action. Audit cleanup after 30 days occurs on subsequent activity only. No IP, content or device fields. Stable broker subjects limited to admin authorization. This is an adapter contract for a single authoritative SQL service, not proof of distributed provider behavior or strong consistency. No hosted SSO, MFA ceremony, production quota, scheduled expiration, key custody or publication. Do not expose externally. Telemetry remains disconnected.

## Checkpoint 36

[Current evidence and unresolved gates](CHECKPOINT.md) supersede earlier status. Release remains blocked.

## Checkpoint 42

See [development results and open gates](RESULTS42.md), [acquisition decisions](INTAKE.md) and [local commands](UBUNTU.md). Release remains blocked.

## Development 45

[Current functionality and open gates](automatic/ACCEPTANCE.md) supersede historical descriptions. Production remains blocked.
