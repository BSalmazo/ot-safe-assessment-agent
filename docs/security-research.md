# Pesquisa de segurança

`otsafe research CVE-2024-12345 --source nvd` usa o cache local. Acrescente `--online` para autorizar uma consulta pública. Os conectores NVD, CVE.org (CVE Services), CISA KEV e FIRST EPSS usam URLs fixas. A única entrada variável na rede é um identificador CVE público validado. Não há redirecionamentos ou credenciais. O cache tem validade de 24 horas, limite de 6 MiB e intervalo mínimo de seis segundos por fonte. O resultado distingue dados em cache, desatualizados, indisponíveis e ausência de registro.

`otsafe research-import productcert FILE --reference URL` importa CSAF local do ProductCERT. `cisa_ics` e `vendor` também aceitam CSAF normalizado de origens HTTPS permitidas. O importador registra o digest e a URL informada. A URL é proveniência declarada, sem verificação criptográfica nem consulta automática. Documentos de fornecedor em PDF/HTML precisam de curadoria offline. Os conectores foram validados com respostas simuladas, não por uma consulta real aos serviços.

CPEs, produtos CSAF e versões CVE representam aplicabilidade potencial. Um registro KEV ou uma pontuação EPSS contextualiza um CVE e não comprova exposição local. O avaliador Siemens continua cruzando modelos, MLFB, revisões e firmware com a evidência da sessão. O produto mantém separados referências, candidatos e achados confirmados.
