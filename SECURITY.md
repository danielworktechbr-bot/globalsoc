# Segurança
Plataforma defensiva de inteligência pública. Não executa malware, não varre
terceiros, não coleta dados privados. Coleta restrita à allowlist de fontes
oficiais (HTTPS, timeout, teto de tamanho). Segredos só via ambiente
(.env.example sem valores). Reporte vulnerabilidades ao mantenedor antes de divulgar.

Camada transversal de segurança/compliance/governança: ver
SECURITY_POLICY.md, SECURITY_AUDIT_REPORT.md e RESIDUAL_RISK_REGISTER.md.
Painel real em `GET /api/governance` (admin quando tokens estão definidos).
