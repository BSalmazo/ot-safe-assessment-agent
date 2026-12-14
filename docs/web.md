# Optional local Web workbench

Run `otsafe web` and open the URL printed in the terminal. Use `--port 0` for a free local port. The service listens only on `127.0.0.1`. Its URL fragment carries an instance token. The browser removes the fragment from the address bar and keeps the token in the current tab.

- **New assessment** accepts an exact IP scope for review and one-run approval. It also supports saved targets. Cancellation is cooperative. A linked run revalidates the saved scope before new activity.
- **History** lists and filters sessions. The session page contains observations, industrial intelligence, findings, evidence and deterministic copilot.
- **Advisory research** reads the local research cache. Populate it from the terminal workbench or CLI.
- **Reports** exports JSON, HTML and CSV. Use browser printing from HTML for PDF.
- **Configuration and diagnostics** displays preferences and dependencies. Manage saved scopes and local evidence imports through the terminal or CLI.

The API requires the instance token and exact loopback Host, rejects cross-origin requests, and uses a restrictive Content Security Policy. The service is intended for a single local operator.
