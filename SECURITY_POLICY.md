# Política de Segurança — GlobalSOC

Plataforma defensiva de inteligência pública. Sem varredura de terceiros,
sem execução de malware/payload, sem coleta de dados privados.

## Controles implementados
- Coleta só HTTPS em allowlist de hosts do catálogo, sem credencial/porta
  não padrão, redirect revalidado, timeout e teto de tamanho (anti-SSRF).
- Feeds XML com DOCTYPE/ENTITY recusados (anti-XXE/expansão).
- Headers de segurança + CSP + `Cache-Control: no-store` na API; HSTS sob HTTPS.
- Rate limiting por IP/rota (coleta mais restrita).
- RBAC viewer/operator/admin por token quando configurado; MFA TOTP de admin
  quando `GLOBALSOC_ADMIN_TOTP_SECRET` está definido.
- Trilha de auditoria encadeada por hash (`audit_events`).
- Segredos só por variável de ambiente; `.env` fora do repositório.

## Limites honestos
Sem tokens, a instância é laboratório local aberto — **não expor à internet**.
TLS da API, cifra de disco/volume e rate limit multi-instância são da
implantação. Ver `RESIDUAL_RISK_REGISTER.md` e `SECURITY_AUDIT_REPORT.md`.

Reporte vulnerabilidades ao mantenedor antes de divulgar publicamente.
