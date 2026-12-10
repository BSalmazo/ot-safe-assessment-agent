# OT Safe Assessment Agent v2.0.0-rc.13

Run `otsafe`, enter an authorized IP, choose an assessment method and review the scope. The results show observed state, service candidates, evidence quality and practical next steps. Reports and deterministic Copilot work without an AI account.

| Method | Scope and evidence |
|---|---|
| Quick Assessment | A short inventory and coverage summary. Advanced scope can authorize one exact TCP connection with zero application bytes. |
| Full Assessment | Available approved evidence, earlier inventory kept in historical context, device identity, protection review and advisory applicability. |
| Passive Assessment | Managed capture and local evidence analysis without target connections. |
| CTF / Isolated Lab | Exact-loopback passive acquisition and offline reviews. Listener metadata is excluded. |

The installed lab starts from an empty workspace and has an independent workload generate traffic after approval. It validates seven communicating endpoints across industrial, general-purpose and unidentified services. A silent listener remains outside capture coverage. Automatic active multi-service discovery, exploit testing and live vendor diagnostic sessions are unavailable. Remote coverage requires an approved observation interface or authorized evidence. A permitted single TCP observation covers that exact port.

The release validation includes a published CVE record compared with synthetic documented product identities on both sides of the firmware boundary. Applicability remains separate from a confirmed finding.

See **INSTALL.md** for offline and online installation. Managed installations can run `otsafe update --channel prerelease` and `otsafe rollback`.
