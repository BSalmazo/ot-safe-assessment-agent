# Install OT Safe Assessment Agent v2.0.0-rc.17

The managed installer requires Linux x86_64 or AArch64, glibc compatible with manylinux2014, and CPython 3.11, 3.12 or 3.13 with the `venv` module. On Debian 13, use `OTSAFE_PYTHON=/usr/bin/python3` to select the system interpreter. If `python3 -m venv` reports that `ensurepip` is missing, ask your administrator to install `python3-venv` through APT. The installer creates a user-level venv and leaves the system Python unchanged.

## Offline installation and upgrade

Download the offline archive and `SHA256SUMS` from the official GitHub release. On the offline machine, place both files in the same directory and verify the exact archive before extracting it.

```bash
bundle=otsafe-2.0.0-rc.17-linux-offline.tar.gz
awk -v file="$bundle" '$2 == file { print }' SHA256SUMS | sha256sum --strict -c - &&
  tar -xzf "$bundle" &&
  (cd "${bundle%.tar.gz}" && OTSAFE_PYTHON=/usr/bin/python3 ./install.sh --offline)
export PATH="$HOME/.local/bin:$PATH"
otsafe
```

The archive contains the wheelhouse for the six architecture and Python combinations. The installer verifies its internal checksums and uses pip without a package index. The terminal workbench is included by default. Choose `--cli-only` for a smaller automation installation. OpenAI dependencies are optional and excluded from the bundle.

## Online installation

Download and verify the source distribution using its entry in `SHA256SUMS`. From the extracted source directory, run `OTSAFE_PYTHON=/usr/bin/python3 ./install.sh`. This installs the workbench and fetches public dependencies from the configured Python package index. To install the wheel in an existing venv, run `python -m pip install './ot_safe_assessment_agent-2.0.0rc17-py3-none-any.whl[tui]'`.

## Installed managed discovery lab

Verify and extract the offline bundle as shown above. From the extracted directory:

```bash
bash scripts/lab-workbench.sh
```

Docker and access to its daemon are required for this demonstration. The first build needs access to Debian's image and package repositories to install system Nmap and Python. The installed workbench uses the bundle's verified wheelhouse. The running lab container has no external network, uses no host network and requires no capture permission. Each launch starts with a fresh workspace and saves reports in the output directory printed before the workbench opens.

1. Open **Doctor** and check that **Managed Nmap lab inventory** is available.
2. Open **Assessment**, enter `127.0.0.73`, and select **Isolated Lab**.
3. Choose **Review scope**, check the eight approved TCP ports and choose **Authorize and start**.
4. Open **Results** to review the three open endpoints, five refused ports, service candidates and follow-up recommendations. TCP 18081 is unidentified. Modbus and HTTP proxy labels are port hypotheses.
5. Open **Results → Details → Advanced** and choose **Export HTML report** and save it under `/output` (for example `/output/rc17-lab.html`). The output directory printed before launch persists on the host.

Run `bash scripts/lab-workbench.sh --validate` to compare observations with the independent fixture and audit the wire for unexpected traffic. The validator uses a fresh temporary workspace and confirms that TCP 18082 remains outside the assessed scope. Regular operation outside this lab supports separately authorized TCP connectivity, approved passive acquisition and offline evidence review. Active multi-service discovery is restricted to the disconnected lab.

## First assessment

Run `otsafe` in an interactive terminal. Choose **Assessment**, enter one authorized IP, and choose **Review scope**. The ordinary scope processes approved workspace evidence and exact-address local loopback listeners when applicable. The port field under **Advanced options** enables one independently authorized TCP connection attempt. Approve this run or choose **Decline**. Use **Results** to open observations, device evidence, Copilot, follow-ups and reports. [Operational assessment and evidence inbox](docs/operational-assessment.md).

To try a synthetic assessment from the extracted offline bundle:

```bash
otsafe config add sample-s7-1200 192.0.2.10 \
  --fixture examples/data/target_fixtures/s7-1200.json --port 102 --port 4840
otsafe sample-s7-1200 --mode full
otsafe sessions list
```

## Rollback, uninstall and data

Run the new installer to upgrade. It prepares and checks a private version directory before atomically updating the executable link. `./rollback.sh` switches back to the previous managed executable. `./uninstall.sh` removes managed release candidate environments and their command link. Configuration, SQLite sessions and reports remain in place. Use `otsafe sessions backup FILE` for a database backup and copy configuration and reports separately.

The default executable directory is `$HOME/.local/bin`. Managed installations live in `${XDG_DATA_HOME:-$HOME/.local/share}/otsafe`. Use `OTSAFE_BIN_DIR` and `OTSAFE_DATA_DIR` to override them. Operator data defaults to `${XDG_CONFIG_HOME:-$HOME/.config}/otsafe`. Use `--config` to select a different configuration path.

Use `otsafe doctor` to inspect installed features and architecture. The wheelhouse targets glibc Linux. The optional local Web interface uses `otsafe web`. Use `--port 0` to choose a free loopback port.

## Integrated updates and rollback

On a managed RC.5 or later installation, run `otsafe update --check` to review the available release or `otsafe update` to review and approve installation. Use `--channel stable` or `--channel prerelease` to select a channel explicitly. The default follows the installed release. The prerelease channel also includes newer stable releases. Use `--yes` for explicitly approved noninteractive installation.

The terminal **Updates** page provides channel selection, release notes, download progress, approval, rollback and restart. It contacts only the official public repository and GitHub release-asset hosts. The updater verifies SHA-256 and rejects unsafe archive members, stages privately, runs installer checks and restores the previous executable on installation failure. You can run `otsafe rollback` to restore the previous executable. If the restored release predates integrated rollback, retain its matching managed installer or reinstall a compatible release with the verified offline bundle.

Updates require the managed installer layout, Linux glibc 2.17 or newer, and CPython 3.11, 3.12 or 3.13 with venv support. Configuration, SQLite sessions and reports remain outside staged installations. A pip-only installation still follows its normal packaging workflow.

## Optional third-party simulators

For a managed RC.16 installation, add the three optional simulator packages to the same user-level environment:

```bash
otsafe_entry=$(readlink -f "$(command -v otsafe)")
"${otsafe_entry%/*}/python" -m pip install 'pymodbus==3.16.3' 'asyncua==2.2.0' 'python-snap7==3.8.0'
otsafe lab list
```

For a source or wheel installation, select the `simulators` extra in the workbench environment. The packages and their dependencies are separate from the offline distribution. Native wheel availability matters for asyncua's cryptography dependency. An offline lab environment requires a separately prepared optional wheelhouse. Integrated application updates recreate the managed environment, so reinstall optional simulator packages when needed.

## Try the imported inventory workflow

From the extracted offline bundle, run:

```bash
fixtures=examples/data/inventory_fixtures
otsafe 127.0.0.1 --offline \
  --inventory "synthetic:nmap=$fixtures/nmap.xml" \
  --inventory "synthetic:tshark=$fixtures/tshark.json" \
  --inventory "synthetic:zeek=$fixtures/zeek.json" \
  --inventory "synthetic:suricata=$fixtures/suricata.json"
```

In a source checkout, use `fixtures=data/inventory_fixtures`. The inputs are local exports from a controlled fixture and the command sends no target traffic. Use `otsafe lab run snap7` after installing the optional simulator packages to validate classic S7 diagnostics entirely on loopback.

## Select operational evidence directly

Open **Assessment**, enter the authorized IP, and use **Add evidence file**. Choose offline for existing evidence. The workbench recognizes the file and calculates the original SHA-256. For PCAPNG or large supported captures, install the optional system `tshark` package if it is absent. Plain Wireshark exports and the existing small classic PCAP reader remain usable without it.

Use **Attach evidence** on a completed assessment to create a linked offline report. Use **Equipment validation** to compare the report with a separate target-bound engineering reference. See the [physical equipment readiness guide](docs/physical-equipment-readiness.md).

## Manage dependencies

Open **Dependencies** in the terminal, select items with Space, and use **Install selected** or **Repair missing or selected**. Review the download and installation plan before approving. To include Debian system packages, enable **Allow Debian system changes** before reviewing. If the terminal workbench needs administrator authentication, it displays the exact command to run in a separate terminal. With `--terminal-admin` the operating system runs its own sudo prompt. Return to **Dependencies** and choose **Check dependencies** after installation.

```bash
otsafe dependencies check
otsafe dependencies updates
otsafe dependencies recommended
otsafe dependencies install pymodbus asyncua
otsafe dependencies install --system --terminal-admin tcpdump tshark
otsafe dependencies all --system
otsafe dependencies repair
otsafe dependencies repair pymodbus
```

Append `--yes` for explicitly approved noninteractive installation. By default recommended and all operations use Python packages only. Docker and OpenAI are optional. Update review compares Python versions with the approved pins and shows Debian candidates from local package indexes. System package changes require Debian 13. Private Python package changes require the active managed OT Safe installation and never modify system Python.

Selections installed through the manager are kept in a private verified wheel cache and restored offline by compatible managed releases. Packages manually installed in RC14 or a standalone virtual environment have no recorded wheel cache. Select any of those packages you still need in RC15. System packages persist independently of the managed application version.
