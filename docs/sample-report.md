# Red/Blue exercise report - case-18136425

**Verdict:** VERIFIED  |  **Target:** `http://127.0.0.1:5050`  |  **Rounds:** 2  |  **Duration:** 0.6s

## Summary
3 vulnerabilities found, 3 detected by Blue's rules, 3 fixed and re-attacked by Red across 2 round(s). First-attempt fixes for F-2 were bypassed by Red; the Referee's challenge forced a stronger patch.

## Findings

| ID | Type | Severity | Endpoint | Detected | Fixed (round) |
|---|---|---|---|---|---|
| F-1 | SQL injection (CWE-89) | critical | `/search` | yes SQLI-001 | yes (r1) |
| F-2 | Reflected cross-site scripting (CWE-79) | medium | `/greet` | yes XSS-001 | yes (r2) |
| F-3 | Broken object-level authorisation (IDOR) (CWE-639) | high | `/api/invoices/{id}` | yes IDOR-001 | yes (r1) |

## Round log

- Round 1: retested 3, still exploitable: F-2
- Round 2: retested 1, still exploitable: none

## Patches applied by Blue

- Round 1 - F-1 (sqli): **Parameterised query** - User input is bound as a parameter, never concatenated into SQL. _(source: builtin)_
- Round 1 - F-2 (xss): **Strip <script> tags** - Quick mitigation: remove <script> openers from reflected input. _(source: builtin)_
- Round 1 - F-3 (idor): **Object-level authorisation** - Verify the authenticated user owns the requested object before returning it. _(source: builtin)_
- Round 2 - F-2 (xss): **Contextual output encoding** - Blacklists are bypassable (event handlers, SVG, ...). HTML-encode on output instead. _(source: builtin)_
