# RC.5 release readiness

The release pipeline builds the wheel, source distribution and offline bundle from the tagged commit. It reviews every distributable file before publication. Six native Ubuntu jobs cover Python 3.11, 3.12 and 3.13.5 on x86_64 and AArch64. A Debian 13 container on a native ARM64 runner exercises Debian's Python and user-level installation. Consult the release's `VALIDATION.md` and commit checks for observed results.

The operator workflow uses bounded TCP observations, normalized evidence, local advisory matching and offline copilot explanations. Online advisory and update lookups are explicit actions and use public identifiers or release metadata. The acceptance tests use synthetic and isolated infrastructure. Remote Siemens identity, PLCSIM interoperability and physical PLC validation remain outstanding.

[Installation](INSTALL.md) · [Industrial lab scope](docs/industrial-identification.md) · [Security model](docs/security-model.md) · [Draft pull request](https://github.com/BSalmazo/ot-safe-assessment-agent/pull/4)
