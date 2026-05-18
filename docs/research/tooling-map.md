# CTF/Pentest Tooling Map

This file records the external tooling and public knowledge bases that should shape the agent roadmap. The goal is not to rewrite mature tools, but to orchestrate them, parse their outputs, and use the results to choose the next objective step in authorized CTF/lab environments.

## Core Architecture Direction

The agent should become a decision layer over existing tools:

1. Connectivity and scope check.
2. Port and service discovery.
3. Service-specific enumeration.
4. Version/CVE correlation.
5. Web content and parameter discovery.
6. Credential, artifact, and flag discovery.
7. Controlled access proof in CTF/lab mode.
8. Local privilege escalation guidance after access is obtained.
9. Memory update: what worked, what failed, and which paths/tools were useful.

CAI is relevant as an architecture reference: it models cybersecurity work around agents, tools, handoffs, tracing, guardrails, and human-in-the-loop controls. Our MVP should borrow the tool-orchestration pattern, not copy large code blindly.

Source: https://github.com/aliasrobotics/CAI
Source: https://aliasrobotics.github.io/cai/agents/

## High-Value Repositories and Knowledge Bases

| Area | Resource | Why it matters for the agent |
| --- | --- | --- |
| Agent architecture | CAI | Reference for tool-enabled cybersecurity agents, specialized agents, tracing, and CTF workflows. |
| Recon orchestration | AutoRecon | Mature model for nmap-first enumeration, service plugins, command logs, result folders, and suggested manual commands. |
| Methodology | HackTricks | Large practical playbook for enumeration, exploitation paths, web, Linux/Windows, AD, containers, and privilege escalation. |
| Payload/method database | PayloadsAllTheThings | Structured payload and technique reference for common web/app/service classes. |
| Wordlists | SecLists | Standard wordlist source for directory fuzzing, usernames, passwords, DNS, web content, and discovery. |
| Web fuzzing | ffuf | Fast web fuzzer for content, vhost, parameter, and request fuzzing. |
| Web discovery | feroxbuster | Recursive content discovery using wordlists and link extraction. |
| HTTP probing | httpx | Reliable HTTP probing: status, title, tech hints, response metadata, fallback HTTP/HTTPS. |
| Web fingerprinting | WhatWeb | Web technology fingerprinting to guide CMS/framework-specific checks. |
| Vulnerability templates | nuclei + nuclei-templates | Large community template corpus for CVEs, exposures, panels, default creds, misconfigs. |
| Exploit lookup | Exploit-DB/SearchSploit | Offline exploit and PoC lookup by product/version/CVE. Treat PoCs as untrusted and require review/sandboxing. |
| Privilege escalation | PEASS-ng | LinPEAS/WinPEAS/MacPEAS enumerate local escalation vectors after initial access. |
| Privilege escalation | GTFOBins | Maps Unix binaries to escalation/shell/file-read/write/sudo/SUID techniques. |
| Windows living-off-the-land | LOLBAS | Windows binary/script abuse reference for post-access enumeration and escalation reasoning. |
| OT/ICS resources | awesome-industrial-control-system-security | Curated ICS/SCADA tools, labs, protocol resources, and security references. |
| OT/ICS protocols | awesome-industrial-protocols | Protocol-specific reading and tooling for Modbus, S7, DNP3, BACnet, EtherNet/IP, OPC, etc. |
| OT/ICS scanner | scada-scanner | Example of multi-protocol ICS fingerprinting across Modbus, S7, DNP3, BACnet, EtherNet/IP. |
| OT/ICS scanner | PLCscan | PLC identification/fingerprinting reference, especially for ICS lab scenarios. |
| Testing standard | PTES | Full assessment lifecycle: scope, intel, threat modeling, vuln analysis, exploitation, post-exploitation, reporting. |
| Web testing standard | OWASP WSTG | Structured web test categories for auth, session, authorization, input validation, config, and client-side testing. |
| Internal methodology | InternalAllTheThings | AD/internal attack-path taxonomy, tools, and post-access identity/privilege concepts. |
| CTF learning paths | HackThisSite / HTB / TryHackMe repos | Useful recurring patterns and multi-step chains, treated as pattern sources rather than hardcoded answers. |
| OT/ICS tools | ICS-Pentesting-Tools / ICS-Security-Tools / awesome-ics-writeups | Protocol/tool inventory and writeup-derived OT fingerprinting concepts. |

Sources:

- https://github.com/Tib3rius/AutoRecon
- https://hacktricks.wiki/en/generic-methodologies-and-resources/pentesting-methodology.html
- https://github.com/swisskyrepo/PayloadsAllTheThings
- https://github.com/danielmiessler/SecLists
- https://github.com/ffuf/ffuf
- https://feroxbuster.com/
- https://github.com/projectdiscovery/httpx
- https://github.com/urbanadventurer/WhatWeb
- https://github.com/projectdiscovery/nuclei
- https://github.com/projectdiscovery/nuclei-templates
- https://www.exploit-db.com/searchsploit
- https://github.com/peass-ng/PEASS-ng
- https://gtfobins.github.io/
- https://lolbas-project.github.io/
- https://github.com/hslatman/awesome-industrial-control-system-security
- https://github.com/Orange-Cyberdefense/awesome-industrial-protocols
- https://github.com/geeknik/scada-scanner/
- https://ot-pentesting.readthedocs.io/en/latest/plcscan/

## MVP Tool Strategy

### Phase 1: Tool-Aware Recon

The agent should detect which tools are installed and gracefully degrade if missing. It should keep one normalized target state instead of dumping raw output.

Priority adapters:

1. `nmap`: service/version scan, output XML, parse ports/services/scripts.
2. `httpx` or internal HTTP probing fallback: status/title/headers/content length/tech hints.
3. `feroxbuster` or `ffuf`: content discovery with SecLists.
4. `whatweb`: web fingerprinting.
5. `nuclei`: safe-ish template scan in CTF mode, initially limited to exposure/misconfig/default-login/known-CVE detection templates.
6. `searchsploit`: offline lookup from service product/version.

### Phase 2: Objective Reasoning

For each finding, the agent should assign an objective hypothesis:

| Signal | Next action |
| --- | --- |
| FTP open | Anonymous login, listing, text/artifact retrieval, credential reuse. |
| HTTP with links/forms | Crawl, content discovery, parameter discovery, artifact/flag extraction. |
| CMS/framework detected | CMS-specific nuclei templates and exploit lookup. |
| SMB open | Share enumeration and readable file extraction. |
| SNMP open | Community string checks and device/process/user enumeration. |
| Credentials found | Try allowed service reuse in CTF mode and capture proof/flags. |
| Shell/access obtained | Run post-access enumeration and privilege-escalation analyzers. |
| OT protocol open | Fingerprint only by default; active protocol operations must be explicit/lab mode. |

### Phase 3: Learning Model

The local memory should store more than flags:

- Target fingerprint: ports, services, products, versions.
- Tool outputs summarized into normalized findings.
- Chosen tactics and why.
- Success/failure per tactic.
- Useful paths, parameters, credentials pattern, service combinations.
- Confidence score and evidence source.

This allows the agent to learn patterns like: "Gunicorn dashboard with `/data/<id>` often exposes capture/artifact files" without hardcoding one HTB machine.

## Important Design Rule

Do not make the terminal output a raw tool dump. The agent should print concise status and write detailed raw outputs to `data/targets/<target>/scans/` for later review.

Good terminal output:

```text
== Target ==
Destination: 10.129.x.x
Status: connected
Open ports: 21, 22, 80
Services: 21:ftp/vsftpd 3.0.3, 22:ssh/OpenSSH, 80:http/Gunicorn

== Agent Status ==
[1/6] Recon: complete
[2/6] Web discovery: found 38 paths
[3/6] Artifact analysis: found credential candidate
[4/6] Access proof: FTP login worked
[5/6] Flag search: user flag captured
[6/6] Learning: memory updated
```

Raw outputs should be files, not console noise.
