# Registro de Riscos Residuais — GlobalSOC

| Risco | Severidade | Mitigação atual | O que falta |
|---|---|---|---|
| Instância sem tokens exposta | alta | aviso em painel/docs | fechar em produção |
| DNS rebinding em host permitido | média | allowlist HTTPS | resolver e validar IP |
| Rate limit por processo | média | janela em memória | Redis/gateway |
| Licença de fonte não registrada | média | registered≠operational | campo + revisão |
| Score sem calibração | média | incerteza explícita | backtesting |
| Viés de cobertura das fontes | média | aviso no painel | mais fontes validadas |
| TLS/disco da implantação | média | coleta só HTTPS | proxy TLS + volume cifrado |
| Auditoria adulterável por quem tem o banco | baixa | hash encadeado | exportar p/ WORM/SIEM |
| Dependência comprometida | baixa | pip-audit no CI | lockfile com hashes/SBOM |
| Conformidade jurídica não avaliada | alta p/ operação pública | matriz honesta | parecer jurídico |
