# Methodology Corpus Synthesis

This file summarizes the repositories reviewed to expand the agent's reusable knowledge. It captures concepts, phases, tools, and safe decision rules rather than copying challenge-specific solutions or raw exploit payload lists.

## Sources Reviewed

- https://github.com/jasonally/hack-this-site-missions/tree/master
- https://github.com/initstring/pentest-methodology
- https://github.com/penetration-testing-execution-standard/ptes
- https://github.com/OWASP/wstg
- https://github.com/swisskyrepo/PayloadsAllTheThings
- https://github.com/HackTricks-wiki/hacktricks
- https://github.com/projectdiscovery/nuclei
- https://github.com/projectdiscovery/nuclei-templates
- https://github.com/swisskyrepo/InternalAllTheThings
- https://github.com/hackplayers/hackthebox-writeups
- https://github.com/0xneobyte/TryHackMe-Learning-Path-From-Beginner-to-Expert
- https://github.com/hslatman/awesome-industrial-control-system-security
- https://github.com/kh4sh3i/ICS-Pentesting-Tools
- https://github.com/ITI/ICS-Security-Tools
- https://github.com/Orange-Cyberdefense/awesome-industrial-protocols
- https://github.com/neutrinoguy/awesome-ics-writeups

## Agent-Level Methodology

The combined methodology is now represented as phases in `src/pattern_knowledge.py`:

1. Scope and constraints.
2. Intelligence gathering.
3. Threat modeling from observed signals.
4. Vulnerability analysis and correlation.
5. Controlled validation.
6. Post-access read-only enumeration.
7. Reporting and learning.

This is intentionally closer to PTES/WSTG than to a one-box CTF walkthrough. The agent should understand the target state and choose the next safe module, not memorize individual machines.

## Web Patterns Added

From WSTG, PayloadsAllTheThings, HackTricks, nuclei-templates, and HackThisSite-style missions:

- Source/comment disclosure.
- Hidden input trust.
- Client-side JavaScript auth/session logic.
- Cookie/session weaknesses.
- Directory listing and access-control artifacts.
- Backup/source/config exposure.
- LFI/path traversal surfaces.
- Command injection surfaces.
- SQL/database error and parameter tampering surfaces.
- XSS/reflection signals.
- SSRF URL-fetch surfaces.
- IDOR/object-reference surfaces.
- File upload surfaces.
- CORS/header misconfiguration.
- JWT/token analysis.
- Hash/encoded-secret artifacts.
- Nuclei template correlation.

The current implementation focuses on passive recognition and safe evidence collection. Active payload validation remains gated by lab/CTF modules.

## Internal/AD Patterns Added

From InternalAllTheThings, HackTricks, initstring methodology, and common HTB/THM learning paths:

- SMB share exposure and readable file artifacts.
- LDAP/Kerberos/AD identity surface detection.
- ADCS/certificate-services as a high-value internal path once AD is in scope.
- Credential reuse as a bounded validation path.
- Post-access read-only enumeration and privilege-signal extraction.

These are represented as tactics and Brain hints; deeper implementation should be added as separate safe modules.

## OT/ICS Patterns Added

From awesome-industrial-control-system-security, ICS-Pentesting-Tools, ICS-Security-Tools, awesome-industrial-protocols, and awesome-ics-writeups:

- Modbus/TCP on 502.
- Siemens S7 on 102.
- DNP3 on 20000.
- EtherNet/IP on 44818.
- BACnet on 47808.
- OPC UA on 4840.
- IEC 60870-5-104 on 2404.
- OMRON FINS on 9600.
- PCWorx on 1962.

Default rule: fingerprint only. No write/control/start/stop/download actions unless a dedicated OT lab policy explicitly allows it.

## Tooling Decisions

The expanded tool catalog now includes web, internal, post-access, and OT tooling. Important defaults:

- `nuclei` is correlation, not always-on scanning.
- `sqlmap` is optional and lab/authorization-gated.
- `netexec`, `bloodhound-python`, `certipy`, and `ldapsearch` belong to internal/AD mode.
- `plcscan`, `s7scan`, and OPC UA tooling belong to fingerprint-only OT mode by default.
- Raw outputs should be stored under `data/targets/<target>/scans/`, not printed to the console.

## Next Implementation Targets

- Parse nuclei templates by tag/severity to select only relevant subsets.
- Add a real SMB read-only module.
- Add LDAP/AD passive module.
- Add OT protocol fingerprint summaries from open ports/service names.
- Add a web parameter inventory module that clusters IDOR/LFI/SSRF/SQLi-looking parameters without active exploitation.
