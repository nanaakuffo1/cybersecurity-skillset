# Security rules: reference and install notes

Companion to SECURITY-RULES.md (version 1.1, Dec 12, 2026). Not loaded every session; open it when updating the rules.

## Editions used (checked on OWASP's own pages, Dec 11, 2026)

- OWASP Top 10:2025, https://top10.owasp.org/2025/ (the page names no newer edition).
- OWASP ASVS 5.0.0, released May 30, 2025, https://asvs.owasp.org/ . Chapters V1 to V17.
- OWASP Top 10 for LLM Applications 2026, announced Sep 1, 2026, https://genai.owasp.org/top-10-for-llm-applications-2026/
- Reel: Michael Kocher (@michaelpkocher), Dec 10, 2026, https://www.instagram.com/reel/DgyH-vUpukz/
- List: "20 things to have Claude do before launching your app", image shared by Nana, Dec 12, 2026 (author not shown).

The two ASVS citations added in 1.1 (V2 anti-automation for R13, V15 mass assignment for R3) match published write-ups of ASVS 5.0 (requirements 2.4.1 and 15.3.3); they were not checked on OWASP's own page.

## Rule counts

42 rules in total (2 D, 25 R, 7 L, 3 N, 1 C, 3 P, 1 K). 14 credit the reel; P3 comes from the reel alone. 4 credit the list (R3, R4, R13, R16).
35 cite an OWASP Top 10:2025 category, 23 cite an ASVS 5.0 chapter, 8 cite an LLM Top 10 2026 item.

## Changes from version 1.0 (65 rules to 42)

Every v1.0 rule lands in exactly one v1.1 rule; nothing was dropped.

| v1.0 | v1.1 | Change |
| --- | --- | --- |
| D1 to D5 | D1 | Five documents in one rule |
| D6, C4, P1 | D2 | Keeping documents current, said once |
| R1, R3, N5 | R1 | Deny by default, ownership check and never trust the browser |
| R2, N1 | R2 | RLS rule carries the never-disable line |
| New | R3 | Field tampering (mass assignment) |
| New | R4 | Trim API responses |
| R5 | R5 | Unchanged |
| R4, C2 | R6 | Access tests in one rule |
| R6 to R10 | R7 to R11 | Unchanged, renumbered |
| R11, N4 (passwords) | R12 | Adds no plain-text passwords |
| R12, R31 (rate limits), new | R13 | Lockout, rate limits and new bot protection |
| R13 | R14 | Unchanged |
| R14, R15 | R15 | Session and cookie rules merged |
| R16, R17, N2, new lines | R16 | Adds publishable key only in the browser, and rotate first, then scrub |
| R18 | R17 | Unchanged |
| R19, R20, N4 (cards, IDs) | R18 | Keep less and delete on schedule |
| R21 | R19 | Unchanged |
| R22, R23 | R20 | Headers and hardening merged |
| R24, R25, C3 | R21 | Dependency rules merged |
| R26, R27 | R22, R23 | Unchanged |
| R28, R29 | R24 | Error rules merged |
| R30, R31 (alerts) | R25 | Logging and alerts merged |
| L1 | L1 | Unchanged |
| L2, L3, L8 | L2 | What the model may see, in one rule |
| L4, L5 | L3, L4 | Unchanged |
| L6, L7 | L5 | Vetting models and data merged |
| L9, L10 | L6, L7 | Unchanged |
| N3, N6, N7 | N1, N2, N3 | Unchanged |
| C1, C5 | C1 | Points to the test, audit and document steps |
| P2, P3 | P1 | Proof and testing merged |
| P4, P5 | P2, P3 | Unchanged |
| K1 | K1 | Unchanged |

## OWASP Top 10:2025 to rules

| Category | Rules |
| --- | --- |
| A01 Broken Access Control | D1, R1, R2, R3, R4, R5, R6, R11, L2 |
| A02 Security Misconfiguration | R2, R16, R20, R21, R24 |
| A03 Software Supply Chain Failures | R21, R22, L5, N2 |
| A04 Cryptographic Failures | D1, R12, R16, R17, R18, R19 |
| A05 Injection | R7, R8, R9, L4 |
| A06 Insecure Design | D1, D2, R6, N1, C1, P1 |
| A07 Authentication Failures | R1, R12, R13, R14, R15 |
| A08 Software or Data Integrity Failures | R22, R23, N3 |
| A09 Security Logging and Alerting Failures | R25 |
| A10 Mishandling of Exceptional Conditions | R13, R24, P2 |

## OWASP Top 10 for LLM Applications 2026 to rules

| Item | Rules |
| --- | --- |
| LLM01 Prompt Injection | L1, N2 |
| LLM02 Sensitive Information Disclosure | L2 |
| LLM03 Excessive Agency | L3 |
| LLM04 Supply Chain | L5 |
| LLM05 Data and Model Poisoning | L5 |
| LLM06 Unbounded Consumption | L6 |
| LLM07 Misinformation | L7 |
| LLM08 Hidden Context Exposure | L2 |
| LLM09 Vector and Embedding Weaknesses | L2 |
| LLM10 Improper Output Handling | L4 |

## ASVS 5.0 chapters used

V1 Encoding and Sanitization (R8, R9, R11), V2 Validation and Business Logic (R7, R13), V3 Web Frontend Security (R9, R15, R20),
V4 API and Web Service (R23), V5 File Handling (R10), V6 Authentication (R12, R13), V7 Session Management (R14, R15),
V8 Authorization (D1, R1, R3, R4, R5), V9 Self-contained Tokens (R15), V11 Cryptography (R17, R19), V12 Secure Communication (R17),
V13 Configuration (R16, R20), V14 Data Protection (D1, R4, R18, P2), V15 Secure Coding and Architecture (D1, R3),
V16 Security Logging and Error Handling (R24, R25).
Not used: V10 OAuth and OIDC (Supabase Auth handles it; add rules if an app runs its own OAuth server) and V17 WebRTC.
Level: aim for ASVS Level 2 for any app holding client data (a recommendation, not a reel or OWASP requirement for these apps).

## The reel's example values (from its sample client portal)

Lockout after 5 wrong passwords; HTTPS on every page; monthly security updates; roles Owner, Staff, Clients;
sign-out after 30 minutes idle; name and email kept, tax documents kept encrypted, SSN last 4 digits only, card number never stored;
Upload, Encrypt, Store, Delete after 30 days; CCPA and state laws (US), GDPR (EU), UK GDPR, PIPEDA (Canada);
threat map doors: login page high, contact form high, file upload medium, admin panel high.
Add Ghana's Data Protection Act, 2012 (Act 843) for apps serving Ghana (my addition).

## How to make Claude Code load the rules in every project

On your own computer (Claude Code reads ~/.claude/CLAUDE.md in every repo):
1. Copy SECURITY-RULES.md to ~/.claude/security-rules.md
2. Add this line to ~/.claude/CLAUDE.md (create the file if it does not exist): @~/.claude/security-rules.md
3. Start a new Claude Code session and run /memory to confirm it is loaded.

Cloud sessions (Claude Code on the web, and these project threads) do not read your computer's ~/.claude folder.
For those, put a copy in each repo, for example docs/security/SECURITY-RULES.md, and add @docs/security/SECURITY-RULES.md to the repo's CLAUDE.md.
