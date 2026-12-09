# OT Safe Assessment Agent v2.0.0-rc.2

O release candidate reúne avaliação IP-first, evidência industrial offline, advisories estruturados, copiloto determinístico com OpenAI opcional, histórico SQLite e interfaces CLI, TUI e Web local. A distribuição offline foi preparada para Linux x86_64/AArch64 e CPython 3.11/3.12/3.13.

O release não valida interoperabilidade industrial remota, PLCSIM ou PLC físico. A evidência de protocolo offline nunca promove um indício de porta a identidade confirmada. Consulte [prontidão](RELEASE_READINESS.md), [instalação](INSTALL.md) e [laboratório](docs/industrial-identification.md).

O RC.2 acrescenta suporte ao Python 3.13, rodas PyYAML para AArch64 e x86_64, rollback do executável e um pipeline com validação independente antes da publicação.
