# Arquitetura
Backend FastAPI + Uvicorn (v0.3.0) + PostgreSQL/SQLite + frontend estático servido
pela API. Contrato REST estável (mesmos caminhos/formatos do MVP stdlib).
Módulos: catalog (fontes), collectors (RSS/KEV/Advisories + enriquecedores
EPSS/NVD/OSV), db (proveniência/dedup), intelligence (correlação CVE×fonte
+ priorização explicável), service, app (FastAPI: rotas, dashboard, OpenAPI
em /docs), cli (collect/stats/serve via Uvicorn, migrate SQLite→PostgreSQL).
Endpoints síncronos rodam em threadpool. Persistência dual em db.py:
PostgreSQL quando DATABASE_URL está definido (conexão por requisição, sem
lock), SQLite como fallback (acesso serializado por lock em app.get_conn).
SQL portável (ON CONFLICT/COALESCE) com tradução de placeholders contida em
db.py; ver docs/postgresql.md. Segurança: allowlist de hosts do catálogo, só
HTTPS, teto de bytes, timeout, conteúdo externo tratado como dado não
confiável (nunca instrução/executável), sem segredos no repo. Next.js,
agentes multiagente, OpenCTI/MISP/STIX/TAXII e pgvector/OpenSearch são
roadmap — não declarados como prontos.

Governança transversal em `governance.py` (RBAC/MFA, auditoria, retenção,
inventário, controles) integrada à API/dashboard existentes; políticas e
auditoria em cinco passagens nos documentos da raiz (SECURITY_POLICY.md,
SECURITY_AUDIT_REPORT.md, LEGAL_COMPLIANCE_MATRIX.md etc.).
