# HackThisSite Mission Pattern Notes

Source corpus: https://github.com/jasonally/hack-this-site-missions/tree/master

This note intentionally records reusable assessment patterns, not mission-specific answers. The value for the agent is recognizing classes of clues and selecting safe next probes in authorized CTF/lab environments.

## Extracted Pattern Families

| Pattern | Typical signal | Safe agent behavior |
| --- | --- | --- |
| Source/comment disclosure | HTML comments, meta tags, visible hints, internal paths | Parse comments and metadata, fetch same-host referenced paths, classify as info disclosure. |
| Hidden input trust | Hidden fields like `file`, `to`, `role`, `action`, `redirect` | Record as client-side trust signal; do not submit state-changing forms unless lab mode allows it. |
| Client-side auth logic | Inline/external JS with password checks, redirects, cookie logic | Fetch same-host JS, identify exposed auth/redirect/cookie logic, report impact. |
| Cookie weakness/tampering | Cookies lacking `HttpOnly`/`Secure`, role-like cookie names | Report session weakness; avoid mutation outside controlled lab mode. |
| Directory listing/access-control artifact | `Index of /`, `.htaccess`, `.htpasswd`, 403 directories with reachable children | Fetch listed same-host links and classify exposed artifacts. |
| Backup/source exposure | `.zip`, `.tar`, `.bak`, `.old`, source/config/sql files | Inspect text-like evidence, extract credential candidates, correlate with services/admin surfaces. |
| Path traversal/LFI surface | Parameters like `file`, `filename`, `path`, `include`, `download` | Record tampering surface; only use benign proof files or controlled lab fixtures. |
| Command injection surface | Forms/pages that wrap OS tools or diagnostics | Classify surface; active validation requires controlled lab/explicit authorization. |
| SQL/error-driven discovery | Query parameters plus DB error text | Record parameter and verbose error leakage; avoid automated destructive SQLi. |
| Hash/encoded artifact | MD5/SHA/base64-looking values in exposed files | Classify for offline credential analysis in lab data. |
| Legacy CGI/null-byte style | CGI/Perl pages with file/story parameters and legacy errors | Record legacy surface and file-read risk; modern validation must stay benign. |
| Multi-step chaining | small disclosure -> hidden path -> credential -> admin -> post-access | Let auto mode continue while safe evidence-gathering actions remain. |

## Implementation Notes

The agent now uses these patterns in three places:

1. `src/pattern_knowledge.py` stores the reusable taxonomy for the Brain context.
2. `src/recon.py` preserves query strings in discovered same-host links and seeds a few classic high-signal paths.
3. `src/web_assessment.py` performs passive pattern checks for comments, hidden inputs, JS/cookie logic, query parameters, DB errors, hashes and encoded-looking tokens.

The goal is to make the agent better at recognizing the beginning of an attack path without hardcoding a HackThisSite mission or dumping aggressive payloads into public targets.
