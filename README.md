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

## Aviso importante
Este projeto é para **assessment defensivo e autorizado**. Não executa exploit/pentest agressivo. Em OT real, rode apenas com autorização formal e janela de manutenção.
