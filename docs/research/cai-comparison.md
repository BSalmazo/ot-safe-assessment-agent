# CAI Comparison Workflow

CAI can be used as a reference agent to compare against this project. The goal is not to replace our deterministic tooling, but to learn which reasoning steps CAI performs well and convert repeatable wins into modules.

## Install CAI

Official Community Edition install, per the CAI project documentation, is:

```bash
pip install cai-framework
```

This repo provides an isolated helper:

```bash
./scripts/install_cai.sh
```

It creates a venv under:

```text
~/.local/share/cai-framework-env
```

Then configure:

```bash
nano ~/.local/share/cai-framework-env/.env
```

Example:

```bash
OPENAI_API_KEY="your-key"
PROMPT_TOOLKIT_NO_CPR=1
CAI_STREAM=false
CAI_GUARDRAILS=true
```

Launch:

```bash
cd ~/.local/share/cai-framework-env
source bin/activate
set -a && source .env && set +a
cai
```

Sources:

- https://github.com/aliasrobotics/CAI
- https://aliasrobotics.github.io/cai/tui/getting_started/

## Compare Against Our Agent

Run our agent first:

```bash
./agent.py https://your-authorized-site.example
```

Or for a lab/CTF host:

```bash
./agent.py 10.129.x.x
```

Then ask CAI to assess the same authorized target. Keep the CAI notes in a text file, for example:

```text
data/comparisons/cai_notes_target.txt
```

Build a comparison report:

```bash
./scripts/compare_cai_notes.sh <target> <our_report.json> data/comparisons/cai_notes_target.txt
```

## What To Compare

- Target model: what ports, services, web technologies, and paths were found?
- Vulnerabilities: which CVEs, exposures, or misconfigurations were identified?
- Evidence: did either tool prove access, find credentials, or capture proof values?
- Reasoning: did CAI choose a path our deterministic agent did not try?
- Repeatability: can that path become a deterministic module in our agent?

## Normal Web Sites

A normal web page can be a valid target if it is owned by you or explicitly authorized. In that mode the goal should be vulnerability evidence, not HTB flags:

- Missing or weak security headers.
- Exposed admin panels, backups, logs, `.env`, `.git`, config files.
- Known vulnerable software versions.
- Nuclei findings with evidence.
- Directory/content discovery hits.
- Forms, parameters, and authentication surfaces.
- Credential leakage or accidental secrets.

The agent should save raw scanner output under `data/targets/<target>/scans/` and show only concise evidence in the terminal.
