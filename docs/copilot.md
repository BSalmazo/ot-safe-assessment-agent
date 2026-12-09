# Copiloto de avaliação

O copiloto responde a tópicos tipados de identidade, protocolo, advisories e próximos passos. A análise determinística funciona sem conta ou chave. Uma conversa mantém a sequência de tópicos, e os resultados referenciam as posições dos fatos da sessão.

O provedor opcional OpenAI só é acionado por `otsafe chat SESSION --online-ai` e um `OPENAI_API_KEY` no ambiente. Apenas tópicos, tipos, níveis de confiança e referências numéricas deixam a máquina. Valores, IPs, credenciais, texto do operador e payloads não são enviados. A projeção é validada novamente na fronteira do provedor. Há cinco chamadas por instância de conversa, no máximo 32 fatos, timeout de 12 segundos por operação de socket e fallback local em erro ou referência inválida. A saída é uma sugestão sem autoridade para executar ou autorizar operações. Web e TUI usam a análise determinística nesta versão.
