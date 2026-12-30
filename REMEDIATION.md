# Defensive remediation patterns — not confirmed findings
Apply only where actual Task 04 evidence and matching source justify the fix. Keep baseline and patched copy separate.

| Area | Root cause to confirm | Specific defense to implement | Regression expectation |
|---|---|---|---|
| Authentication | Account existence-specific errors, missing throttling, weak session handling | Generic errors, bounded per-account/address rate controls, authenticated random sessions with expiry | Valid own account still logs in; invalid attempts handled uniformly; logout works |
| Access control | No trusted server-side authorization, mass assignment | Central per-object/role authorization and explicit field allowlist | Own records readable; unauthorized access denied; appropriate roles work |
| Input handling | Missing context encoding, schema or path containment | Encode at output, validate schema, keep file resolution inside approved local directory, allowlist safe link schemes | Harmless marker remains text; valid inputs and safe local files work |
| Security headers | Missing context-appropriate hardening or broad CORS | Add justified CSP, nosniff, frame/referrer policy; narrow CORS; HTTPS controls on HTTPS only | Headers match policy; UI scripts/styles and API use remain functional |
| Logging | Secrets in logs or missing audit events | Structured events without credentials, tokens or personal data | Useful event metadata; no secrets in synthetic logs |

For each actual finding: trace root cause in version-matched file/function; identify sibling instances, implement the smallest systemic fix, record commit and evidence. A proxy header alone is not a source-code fix: report the actual layer and residual direct-access risks. Never claim a fix solely because a header was added or a scanner no longer reports it.

## Status rules
- Fixed: same valid proof failed before and passed after, all actual smoke tests green, siblings addressed; residual risk explained.
- Reduced: applied change demonstrably lowers risk but leaves weakness; evidence and remaining risk required.
- Unresolved: not fixed, not retested, or fix failed; candid reason, proposed action and owner. No evidence fabrication.
