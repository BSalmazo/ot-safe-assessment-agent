# Prontidão do RC 2.0.0-rc.2

O RC é voltado a uma estação local de operador. Entrega avaliação IP-first, evidência Siemens importada e simulada, captura offline, consulta pública de advisories com cache, copiloto offline, sessões SQLite e CLI/TUI/Web. A distribuição inclui wheel portátil, sdist e bundle offline com wheels PyYAML para Linux x86_64 e AArch64 em Python 3.11/3.12/3.13.

## Evidência e critérios

- A matriz do PR usa runners Ubuntu nativos x86_64 e ARM64, ambos em Python 3.11, 3.12 e 3.13. Ela testa instalação offline do wheel, uma avaliação simulada, upgrade e remoção. Consulte os checks do commit que acompanha o artefato. A validação extra em Chromium é local, em x86_64.
- O bundle usa wheels públicas, versões limitadas e SHA256. A operação ordinária não instala pacotes nem requer API key ou conta. A configuração e os dados ficam fora das versões instaladas.
- O relatório de testes e as capturas reais de interface acompanham a distribuição preparada. A publicação final permanece decisão do responsável pelo repositório.

## Limites aceitos no RC

- Identificação Siemens remota, PLC físico, PLCSIM e compatibilidade de operação no laboratório não foram validados. Dados industriais usados nos testes são offline, importados ou simulados. A autorização não permite exploração automática nem escrita industrial.
- Os conectores de pesquisa foram exercitados com dublês e uma verificação pública do CVE-2021-44228, sem dados de avaliação. ProductCERT e CISA ICS usam importação CSAF. PDFs/HTML de fornecedor precisam de curadoria. Um candidato de advisory não é um achado confirmado.
- A IA opcional foi testada com provider falso. A Web/TUI usa o copiloto determinístico. A Web é local, sem gestão multiusuário; cadastro e importações usam CLI/TUI.
- A retomada cria uma nova execução vinculada após revalidação. Não continua conexões interrompidas. PDF é produzido pela impressão do HTML no navegador.
- Native ARM64 do core e do instalador é avaliado na matriz. Capturas do navegador e interoperabilidade industrial em AArch64 ficam pendentes.

[Instalação](INSTALL.md) · [Laboratório](docs/industrial-identification.md) · [Segurança](docs/security-model.md) · [Pull request draft](https://github.com/BSalmazo/ot-safe-assessment-agent/pull/4)
