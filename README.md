# OT Lab Security Assessment Agent

Ferramenta de assessment ofensivo/autônomo para ambientes controlados, CTFs, laboratórios web, HTB-like targets e simulações OT/ICS. O projeto começou como um MVP safe-by-design para OT, mas hoje contém dois perfis principais de uso:

- **Assessment controlado / defensivo**: inventário, fingerprint, correlação, exposição web, CVEs, relatório e Brain.
- **Modo operador agressivo**: execução autônoma de cadeia ofensiva contra alvo autorizado, com prova de acesso, pós-acesso, IDOR, JWT, SQLi signals, traversal, SSRF surface, upload surface e admin/action mapping.

A filosofia atual é simples: o agente não deve apenas dizer “tente X”. Ele deve executar os módulos disponíveis sozinho e parar apenas quando:

- obteve prova forte suficiente;
- esgotou os módulos implementados;
- encontrou um bloqueio real;
- precisa de uma credencial, segunda conta, ferramenta externa ou confirmação humana para uma ação de impacto.

> Este projeto deve ser usado somente em alvos próprios, autorizados ou de laboratório. Em ambientes OT reais, qualquer ação ativa deve respeitar autorização formal, janela operacional e risco de disponibilidade.

---

## Sumário

- [Visão geral](#visão-geral)
- [Arquitetura de alto nível](#arquitetura-de-alto-nível)
- [Fluxo de execução](#fluxo-de-execução)
- [Modos de operação](#modos-de-operação)
- [CLI principal](#cli-principal)
- [Módulos implementados](#módulos-implementados)
- [Modo agressivo: cadeia autônoma](#modo-agressivo-cadeia-autônoma)
- [Brain com OpenAI](#brain-com-openai)
- [Estado, memória e relatórios](#estado-memória-e-relatórios)
- [Estrutura do repositório](#estrutura-do-repositório)
- [Dependências e ferramentas externas](#dependências-e-ferramentas-externas)
- [Update na VM Linux](#update-na-vm-linux)
- [Políticas de execução](#políticas-de-execução)
- [OT/ICS: suporte atual e próximos passos](#otics-suporte-atual-e-próximos-passos)
- [Exemplos de uso](#exemplos-de-uso)
- [Portas de evolução](#portas-de-evolução)
- [Limitações conhecidas](#limitações-conhecidas)
- [Modelo mental para desenvolvimento](#modelo-mental-para-desenvolvimento)

---

## Visão geral

O agente é um orquestrador Python que combina:

- preflight de conectividade;
- fingerprint de portas e serviços;
- reconhecimento HTTP;
- descoberta de caminhos e artefatos;
- avaliação web passiva e ativa;
- objetivos CTF/lab;
- exploração controlada em modo agressivo;
- pós-acesso web/API;
- análise local de token/JWT;
- pesquisa de CVE;
- camada opcional de raciocínio via OpenAI;
- persistência de estado por alvo;
- aprendizado local simples.

O entrypoint recomendado é:

```bash
./agent.py <target>
```

Para o modo autônomo ofensivo:

```bash
./agent.py <target> --aggressive --max-steps 40
```

No modo agressivo, a saída padrão vira o **Operator Result**, que mostra:

- status do alvo;
- placar de evidências;
- conquistas reais;
- módulos executados;
- bloqueios;
- motivo de parada.

Exemplo de resultado esperado em um lab vulnerável:

```text
== Operator Result ==
Status: PWNED WEB APP
Report: data/reports/ot_assessment_YYYYMMDDTHHMMSSZ.json
Scoreboard: access=1 post_access=17 findings=16 cves=0

Conquered:
- Auth bypass: http://127.0.0.1:3000/rest/user/login
- JWT/session intel: http://127.0.0.1:3000/rest/user/login
- JWT weakness: http://127.0.0.1:3000/rest/user/login
- Post-access data: http://127.0.0.1:3000/rest/basket/1
- IDOR/object access: http://127.0.0.1:3000/api/users/1
- Privilege/admin signal: http://127.0.0.1:3000/api/Users

Executed:
- Mapped API endpoints: ok -> +1
- Tried auth bypass: ok -> +1
- Reused session for post-access enum: ok -> +6
- Analyzed session/JWT: ok -> +2
- Tested object access/IDOR: ok -> +6
- Tested SQLi signals: miss
- Tested traversal/LFI signals: miss
- Tested SSRF surfaces: miss
- Mapped upload/file surfaces: miss
- Mapped admin/action surfaces: ok -> +3

Blocked: none

Stop: No additional high-value action remains within current modules.
```

---

## Arquitetura de alto nível

```text
               +----------------------+
               |      ./agent.py      |
               | CLI + bootstrap venv |
               +----------+-----------+
                          |
                          v
+------------------+  +---+----------------+  +------------------+
| connectivity.py  |  | nmap_scan.py       |  | recon.py         |
| ping/TCP probe   |  | service/version    |  | HTTP/JS/path map |
+--------+---------+  +---------+----------+  +---------+--------+
         |                      |                       |
         +----------------------+-----------------------+
                                |
                                v
                    +-----------+-------------+
                    | runtime asset builder   |
                    | target + URLs + paths   |
                    +-----------+-------------+
                                |
                                v
+------------------+  +---------+-----------+  +------------------+
| objective_engine |  | web_assessment.py   |  | cve_research.py  |
| flags/ftp/creds  |  | exposure/web checks |  | NVD/searchsploit |
+---------+--------+  +---------+-----------+  +---------+--------+
          |                     |                        |
          +---------------------+------------------------+
                                |
                                v
                    +-----------+-------------+
                    |      auto_agent.py      |
                    | autonomous action loop  |
                    +-----------+-------------+
                                |
                   +------------+-------------+
                   |                          |
                   v                          v
        +----------+---------+      +---------+----------+
        | report/state/data  |      | brain.py           |
        | JSON + memory      |      | OpenAI reasoning   |
        +--------------------+      +--------------------+
```

### Componentes principais

- **`agent.py`**: entrypoint CLI, bootstrap de venv, preflight, fingerprint, recon, montagem de asset runtime, execução dos engines e formatação da saída.
- **`src/auto_agent.py`**: loop autônomo e módulos agressivos. Decide a próxima ação, executa, registra resultados e decide quando parar.
- **`src/recon.py`**: reconhecimento HTTP, parsing de links/forms/scripts, leitura de `robots.txt`, `sitemap.xml`, comentários e referências textuais.
- **`src/web_assessment.py`**: checks web de headers, paths sensíveis, backups, debug/config, cookies, JS, hidden inputs, hashes, tokens, erros SQL e exposições.
- **`src/objective_engine.py`**: objetivos orientados a CTF/lab: flags, FTP anonymous, artefatos, credenciais, reuso de credenciais e SSH post-access quando aplicável.
- **`src/cve_research.py`**: pesquisa CVEs por fingerprints usando NVD e `searchsploit` se disponível.
- **`src/brain.py`**: transforma relatório em contexto compacto para OpenAI e produz análise estruturada.
- **`src/state.py`**: mantém estado persistente por alvo.
- **`src/report.py`**: escreve relatórios JSON e sumariza contadores.
- **`src/tactics.py`**: planner/taxonomia de táticas por fase.
- **`src/pattern_knowledge.py`**: conhecimento metodológico local sintetizado de referências públicas e writeups.

---

## Fluxo de execução

### 1. Bootstrap

`./agent.py` garante a existência de `.venv`, instala `requirements.txt` e reexecuta o processo dentro da venv.

Dependências Python atuais:

```text
PyYAML==6.0.2
paramiko==3.5.1
openai>=1.93.0
```

### 2. Normalização do alvo

Aceita:

```bash
./agent.py 10.129.58.3
./agent.py example.com
./agent.py https://example.com
./agent.py http://127.0.0.1:3000
```

Se o alvo já tem `http://` ou `https://`, o host e a `base_url` são extraídos da URL. Se for IP/host puro, o agente escolhe uma URL base conforme portas abertas.

### 3. Preflight

Por padrão, antes de qualquer assessment:

- tenta ICMP ping;
- faz probe TCP em portas comuns;
- falha cedo se não houver ping nem porta comum aberta;
- registra portas e conectividade no estado do alvo.

Pode ser pulado com:

```bash
./agent.py <target> --skip-preflight
```

### 4. Fingerprint de serviços

`src/nmap_scan.py` usa `nmap` quando instalado para service/version detection nos ports descobertos. O resultado alimenta:

- `state.services`;
- escolha de táticas;
- Brain context;
- pesquisa CVE.

### 5. Recon HTTP

`src/recon.py` visita candidatos HTTP/HTTPS e paths comuns:

- `/`
- `/robots.txt`
- `/sitemap.xml`
- `/admin`
- `/login`
- `/dashboard`
- `/upload`
- `/backup`
- `/backups/`
- `/.git/HEAD`
- etc.

Ele extrai:

- links;
- forms;
- comentários HTML;
- paths em texto;
- paths em JS;
- paths de `robots.txt`;
- paths de `sitemap.xml`;
- expansões automáticas para diretórios interessantes.

Exemplos de expansão:

- `/api/` -> `users.json`, `status.json`, `config.json`, `index.json`
- `/debug/` -> `config.json`, `status.json`, `env.json`
- `/backups/` -> `backup.json`, `db-backup.json`, `db-backup-2026-05.json`
- `/vulnerable/` -> payloads de prova controlada de traversal/CVE simulado

Limites atuais:

- orçamento HTTP recon: `24s`;
- máximo de paths por base: `14`;
- máximo de JS assets por base: `5`.

### 6. Asset runtime

O CLI gera um asset temporário com:

- `target`;
- `base_url`;
- portas abertas;
- paths extras;
- URLs de flags;
- artifact paths;
- credenciais conhecidas;
- modo CTF ligado/desligado.

Esse asset é consumido por `src/agent.py` e `src/objective_engine.py`.

### 7. Objective engine

O engine executa objetivos configurados/derivados:

- captura de flags;
- candidatos a flags;
- FTP anonymous;
- leitura de arquivos texto via FTP;
- download de artefatos HTTP;
- extração de credenciais em artefatos;
- reuso de credenciais;
- SSH post-access enumeration quando há SSH + credencial;
- validações controladas de CVE/lab.

### 8. Web assessment

`src/web_assessment.py` executa checks de aplicação:

- headers ausentes;
- tecnologia/fingerprint via headers e WhatWeb;
- paths sensíveis;
- backups;
- debug/config;
- endpoint interno;
- directory listing;
- tokens/segredos no body;
- hashes;
- base64 suspeito;
- hidden inputs relevantes;
- comentários HTML sensíveis;
- lógica client-side em JS;
- cookies fracos;
- query params suspeitos;
- database error disclosure;
- budget exhaustion quando o tempo acaba.

### 9. Auto loop

`src/auto_agent.py` decide e executa próximos módulos até:

- `max_steps`;
- ação bloqueada;
- stop action;
- esgotar módulos de alto valor;
- em modos não agressivos, coletar prova forte suficiente.

No modo `--aggressive`, o agente continua depois do primeiro acesso/privilégio e tenta mais famílias de ataque.

### 10. Brain

Quando `--brain` está ativo, o relatório é compactado e enviado para OpenAI. O Brain não executa comandos; ele analisa fatos já coletados.

No modo `--auto` e `--aggressive`, `--brain` é ativado automaticamente.

---

## Modos de operação

### Modo padrão

```bash
./agent.py <target>
```

Executa:

- preflight;
- nmap fingerprint;
- HTTP recon;
- objective engine;
- web assessment;
- learning update;
- relatório JSON.

### Modo verbose

```bash
./agent.py <target> --verbose
```

Mostra:

- páginas HTTP;
- paths descobertos;
- tentativas/objetivos individuais;
- contexto de serviços.

### Modo Brain

```bash
export OPENAI_API_KEY="..."
./agent.py <target> --brain
```

Adiciona análise estruturada usando OpenAI.

### Modo Auto

```bash
./agent.py <target> --auto --max-steps 12
```

Liga automaticamente:

- `--quiet`;
- `--brain`;
- `--research`.

Executa o loop autônomo até esgotar caminho útil ou atingir limite.

### Modo Aggressive / Operator

```bash
./agent.py <target> --aggressive --max-steps 40
```

Liga automaticamente:

- `--auto`;
- `--brain`;
- `--research`;
- `--operator`;
- validação ativa independente de rede/domínio.

Esse é o modo “canhão” atual.

### Confirmação antes de exploit-validation

```bash
./agent.py <target> --aggressive --ask-before-exploit
```

Antes de ações ativas marcadas como validation/exploit-like, o agente pergunta:

```text
Run this active validation? [y/N]
```

Ações atualmente sujeitas a confirmação:

- `auth_bypass_probe`
- `idor_probe`
- `post_access_enum`
- `sqli_deep_probe`
- `traversal_probe`
- `ssrf_probe`
- `admin_action_probe`
- `validate_admin_access`
- `validate_simulated_cve`

### Modo CTF

```bash
./agent.py <target> --ctf
```

Habilita objetivos de flag em hostnames públicos controlados. Para IPs privados/HTB, o agente já tenta objetivos compatíveis conforme contexto.

### Nuclei opcional

```bash
./agent.py <target> --nuclei
```

`nuclei` é desligado por padrão por ser pesado/lento. Quando ligado, roda dentro do web assessment.

### Research CVE

```bash
./agent.py <target> --research
```

Usa fingerprints para pesquisar:

- NVD;
- `searchsploit` local quando disponível.

---

## CLI principal

```text
usage: agent.py target [options]
```

Opções atuais:

| Opção | Função |
|---|---|
| `--base-url URL` | Define URL base manualmente. |
| `--policy PATH` | Política YAML. Padrão: `config/policy_controlled.yaml`. |
| `--no-learn` | Não grava aprendizado local. |
| `--skip-preflight` | Pula ping/probe inicial. |
| `--verbose` | Mostra detalhes e tentativas. |
| `--brain` | Usa OpenAI como camada de raciocínio. |
| `--brain-model MODEL` | Modelo OpenAI. Padrão: env `OPENAI_MODEL` ou `gpt-4o-mini`. |
| `--brain-share-secrets` | Permite enviar flags/credenciais ao Brain sem redigir. |
| `--nuclei` | Ativa nuclei no web assessment. |
| `--research` | Ativa pesquisa CVE/exploit references. |
| `--ctf` | Força objetivos CTF/flag em hostname público controlado. |
| `--quiet` | Saída compacta. |
| `--operator` | Saída operador: conquered/executed/blocked. |
| `--chat` | Abre chat pós-análise com Brain. |
| `--auto` | Loop autônomo. |
| `--max-steps N` | Máximo de ações no loop auto/aggressive. |
| `--aggressive` | Modo autorizado agressivo; ativa auto/brain/research/operator. |
| `--ask-before-exploit` | Pede confirmação antes de ações ativas. |
| `--active-lab` | Alias legado para validação ativa controlada. Preferir `--aggressive`. |

---

## Módulos implementados

### Conectividade e fingerprint

- `preflight_connectivity`
- `nmap_service_fingerprint`
- escolha automática de `base_url`
- múltiplas candidate base URLs por portas HTTP comuns

Portas HTTP consideradas:

```text
80, 443, 8080, 8000, 5000, 8443, 3000
```

### Reconhecimento HTTP

- crawling limitado de paths comuns;
- parsing de links/forms;
- parsing de comentários;
- parsing de robots/sitemap;
- extração de paths em texto e JS;
- priorização de paths por tokens (`/api/`, `/rest/`, `login`, `user`, `admin`, `backup`, `debug`, `config`, etc.).

### Web assessment

Tipos de findings:

- `security_header_missing`
- `sensitive_path_exposed`
- `technology_disclosure`
- `technology_fingerprint`
- `vulnerability_signal`
- `sensitive_data_exposed`
- `session_cookie_weakness`
- `source_comment_disclosure`
- `client_side_trust_signal`
- `client_side_logic_disclosure`
- `parameter_tampering_surface`
- `database_error_disclosure`
- `hash_artifact_discovered`
- `encoded_secret_candidate`
- `api_surface_discovered`
- `auth_surface_discovered`
- `api_injection_signal`
- `business_logic_surface`
- `assessment_budget_exhausted`

### CTF/lab objectives

- `flag_captured`
- `flag_candidate`
- `credential_found`
- `access_proven`
- `cve_exploited`
- `post_access_enumeration`
- `privilege_escalation_signal`

### Modo agressivo / auto-agent

Tipos adicionais de evidência:

- `jwt_claims_analyzed`
- `jwt_weakness_signal`
- `idor_signal`
- `authenticated_object_access`
- `sqli_deep_signal`
- `path_traversal_signal`
- `ssrf_surface_discovered`
- `ssrf_behavior_signal`
- `upload_surface_discovered`
- `admin_action_surface`

---

## Modo agressivo: cadeia autônoma

O loop agressivo atual prioriza:

1. API mapping.
2. Auth bypass.
3. Pós-acesso com token/sessão.
4. JWT/session analysis.
5. IDOR/object access.
6. SQLi deep probe.
7. Traversal/LFI probe.
8. SSRF probe.
9. Upload/file surface mapping.
10. Admin/action surface mapping.
11. Targeted fetch final de paths relevantes.

### API surface probe

Candidatos comuns:

```text
/api
/api/v1
/api/users
/api/user
/api/login
/api/auth/login
/auth/login
/login
/graphql
/swagger.json
/openapi.json
/rest/products/search?q=
/rest/user/whoami
/rest/user/login
/rest/admin/application-configuration
/rest/basket/1
```

Classifica respostas como:

- API pública;
- superfície auth/user;
- superfície business object;
- sinal de injection por erro SQL/database.

### Auth bypass probe

Testa endpoints de login/auth com payloads controlados de bypass SQLi-style. Se a resposta indicar sessão/token/usuário, registra:

```text
access_proven: active_auth_bypass
```

Também extrai material de autenticação quando possível.

### Auth material

Quando encontra token, salva em `runtime_context.auth_material`:

```json
{
  "type": "bearer",
  "token": "...",
  "source": "http://target/rest/user/login",
  "user_hint": "admin",
  "token_preview": "eyJhbGci...abc123"
}
```

O token completo fica no relatório JSON local. O Brain recebe versão redigida por padrão.

### Post-access enum

Reutiliza Bearer token ou cookie contra endpoints como:

```text
/rest/user/whoami
/api/me
/me
/api/Users
/api/users
/api/user
/api/profile
/profile
/rest/basket/1
/api/BasketItems
/api/Cards
/api/Orders
/api/Feedbacks
/api/Complaints
/rest/admin/application-configuration
/admin
/dashboard
/api/Challenges
```

Ignora superfícies de baixo valor como `languages`, assets estáticos, JS/CSS.

### JWT analysis

Decodifica JWT localmente e registra:

- claims de identidade;
- claims de role/scope/permissions;
- `alg=none/null`;
- ausência de `exp`.

### IDOR probe

Gera URLs por templates e mutação de IDs:

```text
/api/users/{id}
/api/Users/{id}
/api/user/{id}
/rest/user/{id}
/rest/basket/{id}
/api/Baskets/{id}
/api/BasketItems/{id}
/api/Orders/{id}
/api/Cards/{id}
/api/Feedbacks/{id}
/api/Complaints/{id}
```

IDs testados atualmente:

```text
1, 2, 3, 4, 5
```

Sinais reconhecidos:

- `idor_user_object_access`
- `idor_business_object_access`
- `idor_privileged_object_access`

### SQLi deep probe

Muta parâmetros descobertos e parâmetros comuns:

```text
q, search, id, user, email
```

Payloads atuais:

```text
'
"
' OR '1'='1
" OR "1"="1
1' OR '1'='1--
```

Registra `sqli_deep_signal` quando encontra erro SQL/database.

### Traversal/LFI probe

Parâmetros-alvo:

```text
file, path, download, filename, template
```

Payloads atuais:

```text
../../../../etc/passwd
..%2f..%2f..%2f..%2fetc%2fpasswd
....//....//....//etc/passwd
```

Registra `path_traversal_signal` quando vê markers como `root:x:0:0`, `daemon:x:` ou prova controlada.

### SSRF probe

Mapeia sinks URL-like:

```text
url, uri, callback, webhook, fetch, import, avatar, redirect, proxy
```

Valores de teste atuais:

```text
http://127.0.0.1:1/
http://localhost:1/
file:///etc/passwd
```

Registra:

- `ssrf_surface_discovered`
- `ssrf_behavior_signal`

### Upload surface probe

Mapeia superfícies de:

```text
upload, import, avatar, image, file, attachment
```

Hoje é discovery/surface mapping. Ainda não faz upload ativo.

### Admin action probe

Usa sessão autenticada para mapear superfícies admin/action sem executar mudanças destrutivas. Procura contexto com termos:

```text
admin, role, permission, config, delete, manage
```

Registra `admin_action_surface`.

---

## Brain com OpenAI

O Brain é uma camada de análise, não executor. Ele recebe um JSON compacto com:

- target;
- base URL;
- portas;
- serviços;
- resumo HTTP;
- summary;
- observações bem-sucedidas;
- observações falhas;
- módulos disponíveis;
- metodologia local;
- knowledge patterns;
- hints OT/ICS;
- auto narrative quando existe.

Por padrão, `credential_found`, `flag_captured`, `flag_candidate` e evidências de acesso com `:` são redigidos.

Arquivos relevantes:

- `src/brain.py`
- `src/pattern_knowledge.py`
- `docs/research/cai-comparison.md`
- `docs/research/hackthissite-patterns.md`
- `docs/research/methodology-corpus-synthesis.md`
- `docs/research/tooling-map.md`

### Prompt/doctrine interno

O Brain usa lentes especializadas:

- Web/API pentester;
- Business logic;
- Bug bounty;
- Triage;
- Thought-router;
- Network/OT;
- Tool discipline;
- DFIR/reporting.

A regra principal é: não inventar. Só pode chamar algo de confirmado se o JSON contém evidência bem-sucedida.

---

## Estado, memória e relatórios

### Relatórios

Relatórios são salvos em:

```text
data/reports/ot_assessment_<timestamp>.json
```

Contêm:

- `summary`
- `findings`
- `proofs`
- `flags`
- `objectives`
- `runtime_context`
- `auto`
- `brain_context`
- `brain_analysis`

### Estado por alvo

Cada alvo tem estado em:

```text
data/targets/<safe_target_name>/state.json
```

Guarda:

- conectividade;
- portas;
- serviços;
- HTTP context;
- credenciais;
- objetivos;
- táticas;
- relatórios.

### Aprendizado local

Memória local:

```text
data/knowledge/observations.jsonl
```

Usada para:

- registrar execuções;
- reaproveitar paths de flags/objetivos;
- sumarizar sucessos/falhas.

### Logs

Políticas apontam para:

```text
data/reports/audit.log
data/reports/decisions.log
```

---

## Estrutura do repositório

```text
.
├── agent.py                         # CLI principal + bootstrap venv
├── update                           # updater Linux principal
├── requirements.txt                 # dependências Python
├── system-packages.txt              # pacotes APT base
├── config/
│   ├── policy.yaml                  # política passiva/safe default
│   ├── policy_controlled.yaml       # política padrão do CLI atual
│   ├── policy_ctf.yaml              # política CTF local
│   ├── policy_htb.yaml              # política HTB/private ranges
│   ├── policy_lab_proof.yaml        # lab proof controlado
│   ├── policy_simulated_active.yaml # simulação ativa controlada
│   └── tool_catalog.yaml            # catálogo de ferramentas e referências
├── data/
│   ├── assets_example.json
│   ├── assets_ctf.json
│   ├── assets_htb.example.json
│   ├── assets_lab.json
│   ├── reports/
│   ├── targets/
│   └── knowledge/
├── docs/research/
│   ├── cai-comparison.md
│   ├── hackthissite-patterns.md
│   ├── methodology-corpus-synthesis.md
│   └── tooling-map.md
├── scripts/
│   ├── demo_ctf_flag.sh
│   ├── demo_lab_proof.sh
│   ├── demo_simulation.sh
│   ├── install_cai.sh
│   ├── run_htb_objectives.sh
│   ├── run_mvp.sh
│   └── update_linux.sh
└── src/
    ├── agent.py
    ├── auto_agent.py
    ├── brain.py
    ├── collectors.py
    ├── connectivity.py
    ├── correlation.py
    ├── ctf_engine.py
    ├── cve_research.py
    ├── knowledge.py
    ├── nmap_scan.py
    ├── objective_engine.py
    ├── pattern_knowledge.py
    ├── policy.py
    ├── proof_engine.py
    ├── recon.py
    ├── report.py
    ├── risk.py
    ├── state.py
    ├── tactics.py
    └── web_assessment.py
```

---

## Dependências e ferramentas externas

### Python

Instaladas automaticamente no `.venv`:

```text
PyYAML
paramiko
openai
```

### Pacotes APT base

`system-packages.txt` e `update` instalam/esperam:

```text
git
python3
python3-venv
python3-pip
rsync
nmap
curl
ftp
netcat-openbsd
ca-certificates
unzip
jq
golang-go
file
ldap-utils
sqlmap
john
hashid
hashcat
python3-impacket
rustc
cargo
pipx
sshpass
whois
dnsutils
```

### Ferramentas opcionais por família

Web:

- `ffuf`
- `feroxbuster`
- `gobuster`
- `httpx`
- `nuclei`
- `interactsh-client`
- `whatweb`
- `sqlmap`

Exploit/CVE/credenciais:

- `searchsploit`
- `jwt_tool`
- `john`
- `hashid`
- `hashcat`

Internal/AD:

- `smbclient`
- `smbmap`
- `enum4linux`
- `ldapsearch`
- `certipy`
- `netexec`
- `bloodhound-python`

OT/ICS:

- `plcscan`
- `s7scan`
- referências ICS clonadas em `~/.local/share/ot-agent-references`

Nem todas as ferramentas são chamadas diretamente pelos módulos atuais. O catálogo existe para orientar evolução e instalação.

---

## Update na VM Linux

O fluxo recomendado na VM é manter uma pasta simples, por exemplo:

```text
/home/balmazo/Desktop/folder
```

O `update`:

1. clona/atualiza o repo em `~/.cache/ot-safe-assessment-agent`;
2. instala pacotes base via APT;
3. instala pacotes opcionais via APT quando disponíveis;
4. instala ferramentas Go;
5. tenta instalar releases binários;
6. instala ferramentas via `pipx`;
7. clona referências metodológicas;
8. sincroniza arquivos para a pasta destino;
9. cria/atualiza `.venv`;
10. imprime status de ferramentas.

Uso:

```bash
./update
```

Destino customizado:

```bash
./update /home/balmazo/Desktop/folder
```

Ou:

```bash
AGENT_DEST_DIR=/home/balmazo/Desktop/folder ./update
```

Ferramentas podem aparecer como `MISS` por incompatibilidade de distro/arquitetura, falha de `go install`, ausência em APT ou falha de build Python/Rust.

---

## Políticas de execução

As políticas YAML ainda existem porque o projeto mantém compatibilidade com o MVP safe-by-design.

### `config/policy.yaml`

Perfil passivo:

- `passive_only: true`
- exige aprovação ativa;
- bloqueia aggressive scan, fuzzing e exploit attempt;
- escopo restrito.

### `config/policy_controlled.yaml`

Padrão atual do CLI:

- `passive_only: false`
- `require_explicit_active_approval: false`
- permite hostnames;
- permite ranges privados e HTB-like;
- ação principal: `run_objectives`.

### `config/policy_ctf.yaml`

Perfil CTF local:

- captura de flag;
- objetivos CTF;
- loop sem janela operacional.

### `config/policy_htb.yaml`

Perfil HTB/private lab:

- ranges `10.10.0.0/16`, `10.129.0.0/16`, `127.0.0.0/8`.

### `config/policy_lab_proof.yaml`

Perfil de prova controlada local:

- permite `controlled_lab_proof`;
- mantém bloqueios de exploit/fuzzing.

### Observação importante

O modo `--aggressive` é uma camada operacional do CLI/auto-agent. Ele declara que o alvo é autorizado e habilita validações ativas do loop autônomo. As policies continuam relevantes para o core antigo e para execuções manuais via `src/agent.py`.

---

## OT/ICS: suporte atual e próximos passos

### Suporte atual

O agente reconhece portas/protocolos OT/ICS para planejamento e Brain hints:

```text
102    Siemens S7 / ISO-TSAP
502    Modbus/TCP
1962   PCWorx/PLCnext hints
2404   IEC-104
4840   OPC UA
9600   Omron FINS / industrial hints
20000  DNP3
44818  EtherNet/IP
47808  BACnet
```

`src/tactics.py` inclui `ot_protocol_fingerprint` quando portas ou nomes de serviço indicam OT.

`config/tool_catalog.yaml` lista ferramentas e referências OT/ICS:

- PLCscan;
- s7scan;
- OPC UA client tooling;
- scada-scanner;
- awesome ICS security;
- awesome industrial protocols;
- ICS pentesting tools;
- ICS security tools.

### Limitação atual em OT/ICS

O suporte OT ainda é majoritariamente de fingerprint/planejamento. O agente não executa escrita em PLC, alteração de coils/registers, upload/download de lógica ou comandos de controle de processo. Isso é intencional para manter separação entre laboratório web/CTF agressivo e ambiente OT real.

### Próximas portas OT/ICS

- parsing de saída de `plcscan`;
- parsing de saída de `s7scan`;
- enum OPC UA read-only;
- enum Modbus read-only com allowlist;
- BACnet Who-Is/I-Am passivo/baixo impacto;
- DNP3/IEC-104 fingerprint seguro;
- perfis de risco por criticidade de processo;
- integração com janelas operacionais e “approval gates” por ação.

---

## Exemplos de uso

### Juice Shop / app local vulnerável

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
./agent.py http://127.0.0.1:3000 --aggressive --max-steps 40
```

### HTB

```bash
sudo openvpn vpn.ovpn
./agent.py 10.129.x.x --aggressive --max-steps 40
```

### Site próprio com Brain

```bash
export OPENAI_API_KEY="..."
./agent.py https://seu-lab.example --aggressive --max-steps 40
```

### Assessment sem modo agressivo

```bash
./agent.py https://www.exemplo-autorizado.com --brain --research
```

### Rodar com base URL específica

```bash
./agent.py 10.10.11.123 --base-url http://10.10.11.123:8080
```

### Usar nuclei manualmente

```bash
./agent.py https://target.example --nuclei
```

### Chat com Brain depois da execução

```bash
./agent.py https://target.example --auto --chat
```

---

## Portas de evolução

### 1. Loot store

Criar `data/loot/<target>.json` com:

- token preview;
- endpoints conquistados;
- objetos acessados;
- usuários/roles extraídos;
- IDOR targets;
- admin/action surfaces;
- proofs prontos para relatório.

### 2. Safe write/tampering

Módulos futuros:

- alterar perfil próprio;
- alterar basket próprio;
- criar feedback próprio;
- testar PUT/PATCH reversível;
- pedir confirmação antes de alteração de estado.

### 3. Segunda conta para IDOR real

Módulo `second_account_idor`:

- recebe credenciais A/B;
- autentica ambas;
- compara objetos;
- tenta ler objeto de B com sessão A;
- prova quebra de tenant/user boundary.

### 4. Upload exploitation

Hoje só mapeia upload surface. Próximo passo:

- teste de extensão;
- teste MIME;
- polyglot controlado;
- upload e fetch de arquivo inofensivo;
- detecção de execução apenas com confirmação.

### 5. SSRF com callback real

Integração com:

- `interactsh-client`;
- callback listener local;
- DNS/HTTP out-of-band proof.

### 6. Integração real com ferramentas externas

O catálogo já lista várias ferramentas. Próximos parsers úteis:

- `ffuf` JSON;
- `feroxbuster` JSON;
- `nuclei` JSONL;
- `sqlmap` output;
- `jwt_tool` output;
- `netexec` output;
- `smbmap` output;
- `ldapsearch` LDIF;
- `certipy` output.

### 7. Multi-agent local

Possível divisão futura:

- Recon Agent;
- Web/API Exploit Agent;
- Auth/JWT Agent;
- Internal/AD Agent;
- OT Safety Agent;
- Reporting/Brain Agent.

Hoje isso está concentrado em `auto_agent.py` + `brain.py`.

### 8. Planner mais inteligente

O planner atual é determinístico. Próximos passos:

- pontuação de módulos por evidência;
- evitar módulos com baixa chance;
- repetir módulos após novos achados;
- usar Brain para escolher módulo, mas executor local para validar;
- guardar histórico de eficiência por alvo/tipo.

---

## Limitações conhecidas

- O modo agressivo ainda é web/API-centric.
- Não há shell exploitation genérico.
- Não há reverse shell, payload staging ou execução remota de comandos.
- Upload exploitation ainda é surface mapping.
- SSRF ainda não tem callback OOB integrado.
- IDOR usa IDs pequenos e heurísticas simples.
- SQLi deep probe procura principalmente erro/sinal, não extração.
- JWT analysis decodifica e sinaliza fraquezas simples, mas não faz brute force de segredo.
- Nuclei fica desligado por padrão por custo de tempo.
- OT/ICS ainda não executa probes de protocolo industrial com parser completo.
- O Brain depende da qualidade do JSON local e não deve inventar findings.

---

## Modelo mental para desenvolvimento

Para adicionar um novo módulo ofensivo:

1. Adicionar novo `objective_type` em `AUTO_WEB_FINDING_TYPES` quando ele deve contar como finding/post-access.
2. Criar função auxiliar de candidatos/sinais.
3. Adicionar decisão em `choose_next_action`.
4. Implementar execução em `_run_action`.
5. Atualizar `build_auto_narrative`.
6. Atualizar contadores em `agent.py` e `src/report.py` se necessário.
7. Atualizar `print_operator_result` se for uma conquista importante.
8. Adicionar ferramenta ao `config/tool_catalog.yaml` se depender de binário externo.
9. Validar com:

```bash
python3 -m py_compile agent.py src/*.py
git diff --check
```

### Convenções de módulo

- Sempre usar timeouts curtos.
- Preferir `curl` com `--max-time` e `--connect-timeout`.
- Limitar número de candidatos.
- Registrar `status`, `added`, `before`, `after` no auto loop.
- Distinguir `miss`, `ok`, `blocked`, `skipped`, `stop`.
- Não chamar hipótese de prova sem evidência no body/status.
- Redigir payload/token quando for para o Brain.

---

## Aviso de uso

Este projeto é para ambientes autorizados. O modo `--aggressive` assume que o operador tem permissão para testar o alvo. Em produção, especialmente OT/ICS, use confirmação humana, janela de manutenção e escopo formal.
