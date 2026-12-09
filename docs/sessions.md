# Sessões e histórico

A CLI com cadastro e a TUI salvam sessões em `sessions.sqlite3`, junto da configuração do operador. A chave do ativo é opaca e vinculada ao alias e IP. O histórico não guarda o IP nem caminhos de evidência; cada execução tem ID próprio, snapshots transacionais, estado final e referências a evidências. Avaliações explícitas antigas continuam gravando os relatórios JSON.

- `otsafe sessions list --asset ALIAS` filtra histórico; `sessions show ID` mostra estado parcial ou final.
- `otsafe sessions compare ID1 ID2` compara observações TCP.
- `otsafe chat ID --topic identity` explica a sessão e guarda o histórico de tópicos.
- `otsafe sessions resume ID` inicia **uma nova execução vinculada** com o cadastro atual do mesmo ativo, que é reavaliado pelo autorizador. Não continua uma conexão interrompida nem reenvia evidência armazenada. Use a CLI completa para adicionar novas fontes.
- `otsafe sessions backup ARQUIVO` publica um backup consistente e recusa sobrescrita. `otsafe --config NOVO/config.json sessions restore ARQUIVO` restaura em uma base nova. Copie a configuração separadamente, se necessário.
- `otsafe sessions prune --days 90` aplica retenção aos registros finalizados, incluindo conversas associadas. Relatórios JSON não são apagados pela retenção do banco. Após uma interrupção abrupta, um registro em andamento pode permanecer disponível como snapshot parcial. A execução antiga não é automaticamente retomada.
