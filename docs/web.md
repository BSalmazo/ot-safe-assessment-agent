# Workbench Web local

Execute `otsafe web` e abra a URL impressa no terminal. Use `--port 0` para uma porta local livre. O Workbench escuta exclusivamente em `127.0.0.1` e não pede cadastro ou senha. O fragmento da URL contém um token aleatório desta instância. O navegador o remove da barra de endereço e mantém o token somente na aba. Não compartilhe a URL com o fragmento. O processo não registra URLs ou tokens.

- Cadastre e aprove alvos pela CLI ou TUI. A Web exibe o inventário e as preferências sem editar a política.
- **Nova avaliação** executa Quick ou Full pelo motor central. O progresso é consultado a cada 650 ms. Parar pede cancelamento cooperativo. Nova execução vinculada revalida o cadastro e não retoma um socket.
- **Histórico** lista e filtra sessões. A página de sessão separa rede, inteligência industrial, achados, evidências e decisões. O copiloto Web é local e determinístico.
- **Pesquisa** consulta o cache de advisories sem chamadas externas. Preencha o cache pela CLI. **Relatórios** exporta JSON, HTML ou CSV. Para PDF use a impressão do navegador a partir do HTML.
- **Configuração e diagnóstico** exibe preferências e dependências. Use `otsafe config` para alterações de escopo.

A API rejeita Host fora do loopback exato, origens cruzadas e requisições sem token. Há CSP restritiva, sem cookies de login ou CORS, e os dados da sessão são inseridos como texto. O acesso foi projetado para uma estação de operador confiável, não para multiusuário ou publicação por proxy. A importação de arquivos arbitrários na interface Web permanece desabilitada; use CLI/TUI para ingestão offline. Não encaminhe a porta para outra rede.
