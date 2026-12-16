# Plano de Remediação — GlobalSOC

## Feito nesta etapa
RBAC/MFA opt-in, headers/CSP, rate limiting, anti-SSRF em redirect,
anti-XXE, auditoria encadeada, inventário/classificação, retenção com
expurgo dry-run, painel de governança, taxonomia do Observatory,
documentação de políticas.

## Próximos passos (ordem sugerida)
1. Registrar licença/termos/limites por fonte no catálogo (SEC-11) e só
   então promover fontes `registered` a `operational`.
2. Usuários nomeados + MFA obrigatório para admin em produção; fechar o
   modo laboratório quando `GLOBALSOC_ENV=production`.
3. Backtesting/calibração do modelo com métricas públicas de erro.
4. Lockfile com hashes + SBOM; rate limit compartilhado (Redis/gateway)
   se houver mais de uma instância.
5. Avaliação jurídica LGPD/GDPR/Marco Civil antes de operação pública:
   DPO, direitos do titular, transferência internacional, contratos.
6. TLS e cifra de volume na implantação; backup testado com restauração.
