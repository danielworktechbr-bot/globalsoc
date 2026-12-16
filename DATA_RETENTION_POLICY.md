# Política de Retenção — GlobalSOC

- Publicações, execuções de coleta e predições:
  `GLOBALSOC_RETENTION_DAYS` (padrão 365 dias).
- Auditoria: `GLOBALSOC_AUDIT_RETENTION_DAYS` (padrão 730 dias).
- Fontes, vulnerabilidades e observações: histórico de inteligência, sem
  expurgo automático (observação de publicação expurgada sai junto).
- Globo DShield: não persistido.
- Segredos: rotação manual pelo operador.

Expurgo: `POST /api/governance/retention/purge` (admin; **dry-run por
padrão**, só apaga com `dry_run=false`, e registra auditoria).
O painel mostra quantos registros já expiraram antes de qualquer exclusão.
