# Security rules: reference and install notes

Companion to SECURITY-RULES.md (version 1.0, Dec 11, 2026). Not loaded every session; open it when updating the rules.

## Editions used (checked on OWASP's own pages, Dec 11, 2026)

- OWASP Top 10:2025, https://top10.owasp.org/2025/ (the page names no newer edition).
- OWASP ASVS 5.0.0, released May 30, 2025, https://asvs.owasp.org/ . Chapters V1 to V17.
- OWASP Top 10 for LLM Applications 2026, announced Sep 1, 2026, https://genai.owasp.org/top-10-for-llm-applications-2026/
- Reel: Michael Kocher (@michaelpkocher), Dec 10, 2026, https://www.instagram.com/reel/DgyH-vUpukz/

## Rule counts

65 rules in total. 24 credit the reel; 4 of those (D5, C4, P1, P5) come from the reel alone, and the other 20 also cite OWASP.
47 cite an OWASP Top 10:2025 category, 30 cite an ASVS 5.0 chapter, 11 cite an LLM Top 10 2026 item.

## OWASP Top 10:2025 to rules

| Category | Rules |
| --- | --- |
| A01 Broken Access Control | D2, R1, R2, R3, R4, R5, R10, L3, N1, N5, C2 |
| A02 Security Misconfiguration | R17, R22, R23, R29, N1, C3 |
| A03 Software Supply Chain Failures | R24, R25, R26, L6, N6, C3 |
| A04 Cryptographic Failures | D3, R16, R17, R18, R19, R21, N2, N4 |
| A05 Injection | R6, R7, R8, L5 |
| A06 Insecure Design | D4, D6, N3, C2, C5, P3 |
| A07 Authentication Failures | R11, R12, R13, R14, N5 |
| A08 Software or Data Integrity Failures | R26, R27, N7 |
| A09 Security Logging and Alerting Failures | R30, R31 |
| A10 Mishandling of Exceptional Conditions | R28, R29, R31, P4 |

## OWASP Top 10 for LLM Applications 2026 to rules

| Item | Rules |
| --- | --- |
| LLM01 Prompt Injection | L1, N6 |
| LLM02 Sensitive Information Disclosure | L2, L3 |
| LLM03 Excessive Agency | L4 |
| LLM04 Supply Chain | L6 |
| LLM05 Data and Model Poisoning | L7 |
| LLM06 Unbounded Consumption | L9 |
| LLM07 Misinformation | L10 |
| LLM08 Hidden Context Exposure | L2 |
| LLM09 Vector and Embedding Weaknesses | L8 |
| LLM10 Improper Output Handling | L5 |

## ASVS 5.0 chapters used

V1 Encoding and Sanitization (R7, R8, R10), V2 Validation and Business Logic (R6), V3 Web Frontend Security (R8, R15, R22),
V4 API and Web Service (R27), V5 File Handling (R9), V6 Authentication (R11, R12), V7 Session Management (R13, R15),
V8 Authorization (D2, R1, R3, R5), V9 Self-contained Tokens (R14), V11 Cryptography (R18, R21), V12 Secure Communication (R18),
V13 Configuration (R16, R23), V14 Data Protection (D3, R19, R20, P4), V15 Secure Coding and Architecture (D1),
V16 Security Logging and Error Handling (R28, R29, R30).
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
