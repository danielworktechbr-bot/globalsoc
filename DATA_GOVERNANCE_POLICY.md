# Governança de Dados — GlobalSOC

## Classificação e inventário
Inventário vivo em `governance.DATA_INVENTORY` e no painel
`GET /api/governance`: público, público de terceiros, público agregado,
interno, interno restrito (auditoria) e secreto (ambiente).

## Proveniência e qualidade
Publicação guarda fonte, URL, resumo, datas e hash SHA-256 único
(deduplicação); observação liga CVE×fonte. O painel mede órfãs, sem URL,
CVEs sem EPSS/CVSS, fontes com erro e publicações sinalizadas por padrão de
prompt injection — números reais do banco, nunca preenchimento fictício.

## Fontes externas
`operational` = conector implementado e testado. `registered` = cadastrada,
sem conector. Licença/termos por fonte ainda **não** estão registrados campo
a campo (pendente SEC-11); redistribuir conteúdo de terceiros exige revisão
de licença e direitos autorais. Resumo é truncado e sempre com link à fonte.

## Observatory
Telemetria observada ≠ dado agregado ≠ indicador publicado ≠ incidente
reportado ≠ incidente confirmado (nenhum é confirmado aqui) ≠
vulnerabilidade divulgada ≠ atividade suspeita não confirmada. Origem do
globo é aproximada; destino/autor nunca são inventados.
