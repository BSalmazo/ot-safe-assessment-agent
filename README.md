# OT Security Assessment Agent (Safe MVP)

MVP de agente para automação de avaliação de risco em ambientes OT, com abordagem **safe-by-design**.

## Objetivo
Automatizar etapas repetitivas de assessment OT sem ações agressivas:
- descoberta passiva
- coleta ativa mínima (quando explicitamente permitida)
- correlação com CVEs/advisories
- priorização de risco OT
- relatório técnico e executivo

## Princípios de segurança
- `passive_only: true` por padrão
- allowlist de ações
- bloqueio explícito de ações agressivas
- limitação de taxa, timeouts curtos e baixa concorrência
- trilha de auditoria completa

## Estrutura
- `src/agent.py`: orquestração principal
- `src/policy.py`: engine de política/guardrails
- `src/collectors.py`: descoberta passiva e coleta mínima
- `src/correlation.py`: correlação de vulnerabilidades
- `src/risk.py`: score de risco OT
- `src/report.py`: geração de relatório JSON
- `config/policy.yaml`: regras operacionais de segurança
- `data/assets_example.json`: inventário de exemplo

## Execução
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python src/agent.py --assets data/assets_example.json --policy config/policy.yaml
```

## Demo simulada (recomendado)
Para validar o comportamento do agente na prática com guardrails:
```bash
./scripts/demo_simulation.sh
```

O script roda 3 cenários:
1. Modo passivo padrão (permitido).
2. Tentativa de coleta ativa sem aprovação explícita (bloqueada por política).
3. Coleta ativa mínima com aprovação explícita (permitida e simulada).

Saídas principais:
- `data/reports/ot_assessment_*.json`
- `data/reports/audit.log`
- `data/reports/decisions.log`

## Demo de prova controlada em lab
Para ver a etapa de prova de acesso funcionando contra um HMI simulado:
```bash
./scripts/demo_lab_proof.sh
```

O script sobe um serviço local em `127.0.0.1:8088`, tenta executar a prova sem aprovação explícita e depois roda a prova aprovada. O relatório deve mostrar:
- `proof_level: L4`
- `access_proven: true`
- `evidence_type: lab_marker_read`

## Demo CTF: capturar flag
Para usar o projeto no modo CTF e rodar objetivos unificados contra um alvo controlado:
```bash
./scripts/demo_ctf_flag.sh
```

Esse modo usa `config/policy_ctf.yaml` e executa a ação `run_objectives` contra os alvos definidos em `data/assets_ctf.json`. Um objetivo pode ser uma flag, acesso/pwn comprovado ou validação de CVE explorada com sucesso.

## Uso em máquinas Hack The Box
Depois de conectar na VPN do Hack The Box e iniciar a máquina:
```bash
./agent.py 10.10.11.123
```

Para melhor fingerprint de serviços no Linux, instale também o Nmap:
```bash
sudo apt install -y nmap
```

As dependências de sistema ficam em `system-packages.txt`, e as dependências Python ficam em `requirements.txt`. Na VM Linux, o script recomendado de atualização é `scripts/update_linux.sh`; ele atualiza o repositório, instala pacotes apt, atualiza o `.venv` e deixa `agent.py` pronto para execução.

O `update` também tenta instalar ferramentas auxiliares por família: web (`ffuf`, `feroxbuster`, `gobuster`, `httpx`, `nuclei`, `whatweb`, `sqlmap`), internal/AD (`smbclient`, `smbmap`, `enum4linux`, `ldapsearch`, `certipy`, `netexec`, `bloodhound-python`), credenciais (`john`, `hashid`, `hashcat`, `searchsploit`) e referências OT/ICS em `~/.local/share/ot-agent-references`. Algumas ferramentas podem aparecer como `MISS` se o pacote não existir para a arquitetura/distribuição da VM ou se a instalação via `pipx` falhar; nesses casos o agente degrada para os módulos disponíveis.

Se o serviço web estiver em uma porta ou hostname específico:
```bash
./agent.py 10.10.11.123 --base-url http://10.10.11.123:8080
```

O agente imprime o resultado no terminal, gera um relatório JSON em `data/reports/` e registra aprendizado local em `data/knowledge/observations.jsonl`. Por padrão ele tenta objetivos HTTP simples configurados como caminhos de flag (`/flag`, `/flag.txt`, `/user.txt`, `/root.txt`, `/static/flag.txt`) e reutiliza caminhos que já funcionaram em execuções anteriores.

## Modo Brain com OpenAI
O agente funciona offline por padrão. Para adicionar uma camada de raciocínio com OpenAI, exporte sua chave somente no terminal da VM:
```bash
export OPENAI_API_KEY="sua_chave_aqui"
```

Depois rode:
```bash
./agent.py https://www.exemplo-autorizado.com --brain
```

Nesse modo, os módulos locais continuam coletando os fatos. A OpenAI recebe um resumo compacto do relatório e devolve:
- achados confirmados
- reconhecimento útil
- ruído ou falso positivo
- próximos módulos seguros recomendados
- melhor próximo passo

Por padrão, credenciais e flags descobertas são redigidas antes de enviar o contexto para a OpenAI. Em laboratório/CTF, se quiser permitir envio desses valores para melhorar a análise:
```bash
./agent.py 10.10.11.123 --brain --brain-share-secrets
```

Também é possível escolher o modelo:
```bash
./agent.py https://www.exemplo-autorizado.com --brain --brain-model gpt-4o-mini
```

O `nuclei` não roda por padrão porque pode demorar bastante. Para ativar manualmente:
```bash
./agent.py https://www.exemplo-autorizado.com --nuclei
```

Para pesquisar CVEs e referências de exploração a partir dos fingerprints encontrados, use:
```bash
./agent.py https://www.exemplo-autorizado.com --research
```

Esse modo consulta fontes online como NVD e, se instalado, usa `searchsploit` localmente. Use junto com o Brain para priorização:
```bash
./agent.py https://www.exemplo-autorizado.com --brain --research
```

Para deixar o agente seguir ações sozinho até encontrar prova forte, esgotar caminhos úteis ou bater no limite configurado:
```bash
./agent.py https://www.exemplo-autorizado.com --auto
```

O modo auto usa saída compacta, Brain e research por padrão. Para limitar o número de ações:
```bash
./agent.py https://www.exemplo-autorizado.com --auto --max-steps 8
```

Para conversar com o Brain depois da conclusão:
```bash
./agent.py https://www.exemplo-autorizado.com --auto --chat
```

Em domínios públicos, o agente prioriza assessment web e não executa objetivos orientados a CTF/flags por padrão. Para forçar esse modo em um hostname público controlado:
```bash
./agent.py https://ctf.example.com --ctf
```

As táticas são implementadas como módulos genéricos por comportamento, não por máquina específica. Exemplos atuais:
- flag em caminhos HTTP comuns ou aprendidos
- FTP anonymous e leitura de arquivos de texto
- extração de credenciais em artefatos HTTP candidatos, como PCAPs, logs, backups e downloads
- reutilização de credenciais encontradas contra serviços abertos, como FTP
- descoberta de caminhos em `robots.txt`, `sitemap.xml`, comentários HTML e referências textuais
- classificação de exposições como backups, debug/config, endpoints internos e credenciais simuladas
- reconhecimento passivo de padrões web/CTF: comentários sensíveis, hidden inputs confiados pelo servidor, JavaScript com lógica de auth/cookie, cookies fracos, directory listing, query params suspeitos, erros SQL, hashes e tokens codificados
- conhecimento local de padrões extraído de writeups públicos como HackThisSite, usado como taxonomia para o Brain e para priorizar próximos probes seguros

Antes de rodar os objetivos, ele executa um preflight:
- ICMP ping para confirmar alcance básico.
- Probe TCP em portas comuns.
- Escolha automática de URLs candidatas quando encontra portas web.
- Erro imediato se o alvo não responder por ping nem por portas comuns.

O agente também mantém estado por alvo em `data/targets/<target>/state.json`. Esse arquivo guarda portas, serviços, contexto HTTP, credenciais, objetivos, táticas executadas e relatórios gerados. A execução segue um planner simples baseado em táticas:
- `preflight_connectivity`
- `nmap_service_fingerprint`
- `http_recon`
- `ftp_anonymous_enum`
- `artifact_credential_extraction`
- `credential_reuse`
- `flag_validation`

Para objetivos mais específicos, ainda é possível editar um asset manualmente e rodar o core:
```bash
python src/agent.py --assets data/assets_htb_runtime.json --policy config/policy_htb.yaml --run-objectives
```

## Aviso importante
Este projeto é para **assessment defensivo e autorizado**. A prova de acesso do MVP roda somente contra ativos marcados como `lab_controlled`. Em OT real, rode apenas com autorização formal, janela de manutenção e responsáveis operacionais presentes.
