# Linux AArch64 compatibility

Python 3.11 and 3.12 are the supported test targets. The offline implementation uses Python's standard library and the existing PyYAML 6.0.2 pin. Pytest and its transitive dependencies are development-only. No x86-specific binaries or new native application dependencies are required. PyYAML includes a native extension on supported wheels; availability depends on the Python ABI and libc. Optional OpenAI and legacy Paramiko dependencies are outside the core matrix.

CI declares `ubuntu-24.04` and native `ubuntu-24.04-arm` runners for both Python versions. The runner must be available to the repository. This configuration is not evidence that an ARM64 job has passed. The local validation machine is x86_64. Native ARM64 execution, other Linux distributions, optional dependencies, performance and real equipment integration remain unverified.

On the intended hardware, record distro, libc, Python ABI and `uname -m`. Install `requirements-dev.txt` in a clean venv, then run `python -m pytest -q` and the two offline smoke scripts from the checkout root. Check optional capabilities with `python agent.py doctor`. Confirm that any required wheel or source build resolves for the exact target environment.


Phase 04 packaging keeps the core dependency set unchanged. Textual is an optional extra and is included in the CI matrix so UI navigation and cancellation tests can run under both supported Python versions. Local package, CLI and Textual tests were run on Linux x86_64. The native AArch64 matrix remains pending execution.
