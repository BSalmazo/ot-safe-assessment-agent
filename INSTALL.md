# Instalação do OT Safe Assessment Agent v2.0.0-rc.2

Requisitos: Linux x86_64 ou AArch64 com glibc compatível com manylinux2014, Python 3.11, 3.12 ou 3.13 e módulo `venv`. A CLI, o modo offline e a Web local não exigem conta, chave de API, senha, GitHub autenticado ou privilégios administrativos.

## Bundle offline

Verifique a soma recebida por um canal confiável e extraia:

```bash
sha256sum --ignore-missing --check SHA256SUMS
tar -xzf otsafe-2.0.0-rc.2-linux-offline.tar.gz
cd otsafe-2.0.0-rc.2-linux-offline
./install.sh --offline --tui   # omita --tui para instalar somente o core
export PATH="$HOME/.local/bin:$PATH"
otsafe doctor
```

O bundle contém wheels PyYAML para as seis combinações de arquitetura e Python. O wheel do Workbench e as dependências da TUI são portáveis. O script verifica as somas internas e chama pip com `--no-index`. A opção OpenAI fica fora do bundle.

## Wheel ou código-fonte

Em um ambiente virtual escolhido pelo operador, instale o wheel explicitamente com `python -m pip install ./ot_safe_assessment_agent-2.0.0rc2-py3-none-any.whl`. A instalação por código-fonte com `./install.sh` ou `pip install .` pode consultar o PyPI para dependências públicas. Use `--tui` ou `pip install '.[tui]'` para a interface opcional.

## Primeiro uso sem rede de assessment

A partir do diretório do bundle:

```bash
otsafe config add sample-s7-1200 192.0.2.10 \
  --fixture examples/data/target_fixtures/s7-1200.json --port 102 --port 4840
otsafe sample-s7-1200 --mode full
otsafe sessions list
otsafe web
```

Os dados são sintéticos. Nenhuma avaliação é executada durante a instalação. Abra a URL local apresentada pelo comando Web.

## Upgrade e remoção

Rode o instalador da nova cópia. O script prepara e testa um ambiente virtual separado antes de trocar o link do executável de forma atômica. Mantém versões anteriores para recuperação local. Configuração, sessões e relatórios não estão no diretório de versões. Para restaurar o executável anterior, execute `./rollback.sh` no bundle RC.2; os dados não são revertidos. Use `otsafe sessions backup ARQUIVO` e copie a configuração separadamente para um backup completo do operador. `./uninstall.sh` remove os ambientes do RC gerenciados por este instalador e o link correspondente. Preserva dados do operador. Não substitui comandos de outras instalações.

Os padrões são `$HOME/.local/bin` e `${XDG_DATA_HOME:-$HOME/.local/share}/otsafe`. Para um prefixo alternativo use `OTSAFE_BIN_DIR` e `OTSAFE_DATA_DIR`. A configuração usa `${XDG_CONFIG_HOME:-$HOME/.config}/otsafe` ou `--config`.

## Diagnóstico

- **Comando ausente:** confira o PATH usado pelo terminal, ou execute o arquivo `otsafe` no diretório de instalação.
- **Criar venv falha:** instale o suporte a venv pelo mecanismo da sua distribuição antes de continuar. O instalador não se eleva nem instala pacotes do sistema.
- **Wheel incompatível:** confira `uname -m`, Python 3.11/3.12/3.13, glibc e a soma do bundle. Alpine/musl não é coberto pelo wheelhouse.
- **Web indisponível:** confirme que a porta local está livre ou use `otsafe web --port 0`. Use a URL completa impressa na sessão atual.
- **TUI ausente:** instale com `--tui`; CLI, Web e análises locais continuam disponíveis sem Textual.

Em Debian 13, se `python3 -m venv` informar que `ensurepip` está ausente, peça ao administrador para executar `sudo apt install python3-venv`. O instalador não instala pacotes do sistema. Use `OTSAFE_PYTHON=/usr/bin/python3` para indicar explicitamente o interpretador do Debian.
