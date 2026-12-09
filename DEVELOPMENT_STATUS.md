# Estado do desenvolvimento

Baseline auditado: `2b50e029a394a038a9ca7eee1b295f26ddf456bc`. Branch: `feature/v2-foundation`. As fases 01–05B entregaram escopo IP-first, evidência offline, TCP restrito, CLI/TUI e identificação Siemens offline. A última execução da 05B registrou 140 testes por versão Python em x86_64.

- [x] 06 · Conectores oficiais com consultas públicas, importação, cache, proveniência e fallback.
- [x] 07 · Copiloto interativo determinístico e provider opcional com projeção e referências validadas.
- [x] 08 · Sessões SQLite, histórico, comparação e manutenção de dados.
- [x] 09 · Interface Web local compartilhando o motor e os relatórios.
- [x] 10 · Revisão integrada, testes, documentação de segurança e validação de plataforma.
- [x] 11 · Wheel/sdist, bundle offline, instalador, upgrade, SHA256 e preparação do PR.

Limitações de partida: nenhuma identificação Siemens remota ou interoperabilidade com simulador/PLC validada; AArch64 nativo pendente. Publicação depende da permissão do repositório.

O RC contém CLI, TUI, Web, pesquisa pública controlada, copiloto e sessões persistentes. A matriz do PR inclui Python 3.11/3.12 em Linux x86_64 e AArch64. O relatório final distribuído registra a execução dos checks para o commit de release e a instalação/upgrade do bundle.


## RC.2

- [x] Atualizar PyYAML, wheelhouse e detecção Python 3.13; preservar 3.11/3.12.
- [x] Acrescentar rollback e diagnóstico do pacote Debian python3-venv.
- [x] Isolar build, inspeção de artefatos, validação nativa e publicação em GitHub Actions.
- A confirmação independente do resultado está nos checks do commit e nos assets da pré-release.
