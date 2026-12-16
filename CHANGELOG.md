# Changelog
## 0.4.0 — DEXX Shield fundido
- DEXX Shield deixa de ser ferramenta separada e vira módulo do GlobalSOC
  (`backend/globalsoc/shield/`): detecção de zip/decompression bomb em
  ZIP/TAR sem extrair (metadados, CWE-409/400/22) e de padrão SMS/call
  bomber em logs próprios (rajada, remetentes, repetição, multi-canal;
  destino mascarado). Análise em memória com tetos anti-DoS (upload
  25 MB/5 MB, varredura TAR ≤256 MB descomprimidos, ≤200 mil
  entradas/registros), nome do arquivo só como rótulo, auditoria sem
  conteúdo, papel operator e rate limit próprio na API.
- CLI `globalsoc shield arquivo|logs` (saída 2 se score ≥ 70), endpoints
  `POST /api/shield/archive` e `POST /api/shield/logs`, seção no
  dashboard, `docs/dexx-shield.md` e log de exemplo sintético.
  Somente defesa: não cria bomber, não envia SMS/ligação.
  13 testes novos (63 no total; 4 de integração PostgreSQL pulados
  sem banco de teste).
## Não lançado
- Security, Compliance & Data Governance: módulo `governance.py` transversal
  (RBAC viewer/operator/admin + MFA TOTP opt-in, headers/CSP, rate limiting,
  auditoria encadeada por hash em `audit_events`, inventário/classificação,
  retenção/expurgo dry-run, taxonomia do Observatory, controles com status
  honesto), painel no dashboard, `GET /api/governance`, anti-SSRF em redirect
  e anti-XXE nos conectores, 10 documentos de política/auditoria na raiz.
  Nenhuma conformidade jurídica declarada. 15 testes novos (50 no total).
- PostgreSQL real (v0.3.0): persistência dual — com `DATABASE_URL` o backend
  é PostgreSQL (psycopg 3, schema IDENTITY, upserts ON CONFLICT), sem ele o
  SQLite continua o fallback de laboratório. SQL portável contido em
  `db.py`; comando `globalsoc migrate` copia SQLite→PostgreSQL preservando
  ids/histórico, idempotente. Docker Compose com perfil `postgres` ligando
  a aplicação ao banco; CI roda a suíte também contra PostgreSQL 16.
  8 testes novos (35 no total; 4 de integração PG).
- Padrões de ataque: módulo `attack_patterns.py` classifica as publicações
  coletadas por regras transparentes PT/EN (8 padrões defensivos, evidência
  do termo casado, guarda de negação, multi-rótulo), endpoint
  `GET /api/attack-patterns` e seção no dashboard com contagem real do
  corpus, exemplos, detecção, mitigação e MITRE quando defensável.
  Não é telemetria global nem previsão. 11 testes novos (27 no total).
- Globo de ataques: globo terrestre no dashboard com origem real observada
  (SANS ISC/DShield, `/api/globe`, cache 5 min, país do AS aproximado, sem
  destino/arcos inventados).
## 0.2.0 — FastAPI
Backend migrado de http.server (stdlib) para FastAPI + Uvicorn, mantendo
conectores, contrato REST, dashboard e testes; 8 testes de API novos
(TestClient). PostgreSQL opcional documentado (docs/postgresql.md, perfil
no docker-compose, extra psycopg) — persistência padrão continua SQLite.
## 0.1.0 — MVP
Catálogo de 42 fontes (12 operacionais), coleta real, SQLite com proveniência,
correlação CVE×fonte, priorização explicável P0–P3, dashboard + API, Docker, CI.
