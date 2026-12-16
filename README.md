# GlobalSOC — Global Security Intelligence & Predictive Analysis Platform

Centro de inteligência cibernética **defensivo**, baseado em fontes públicas
(OSINT/CTI): coleta, normaliza, deduplica, correlaciona CVEs entre fontes e
prioriza vulnerabilidades com evidências explicáveis.

> Cobertura real = fontes operacionais listadas no Source Observatory.
> O GlobalSOC **não** monitora toda a internet e não inventa dados:
> sem coleta, o dashboard mostra estado vazio.

## O que funciona hoje (v0.4.0)
- **42 fontes cadastradas, 12 operacionais** (conector implementado e testado):
  CISA KEV, FIRST EPSS, NVD, OSV, GitHub Advisories, CISA Advisories,
  CERT.br, SANS ISC, Unit 42, ESET, Kaspersky, NCSC UK.
- Coleta real RSS/JSON/REST com allowlist anti-SSRF, timeout e teto de tamanho.
- Persistência **PostgreSQL** (com `DATABASE_URL`) ou **SQLite** (fallback
  sem configuração), com proveniência (fonte, hash, datas), deduplicação e
  observações CVE×fonte. Migração de dados SQLite→PostgreSQL incluída
  (`globalsoc migrate`), idempotente e preservando ids/histórico.
- Priorização explicável: KEV + EPSS + CVSS + diversidade de fontes + ransomware,
  com banda P0–P3, evidências, incerteza e horizonte. **Não é certeza.**
- Globo de ataques em tempo real: origem observada dos IPs com mais ataques
  reportados aos sensores SANS ISC/DShield (`/api/globe`, cache 5 min),
  país aproximado pelo registro do AS — destino não publicado, sem arcos inventados.
- **Padrões de ataque** (`/api/attack-patterns`): classificação defensiva e
  explicável das publicações coletadas por regras de palavras-chave PT/EN
  (DDoS, escalação de privilégio, phishing, bomber/abuso de SMS-ligações,
  ransomware, roubo/reuso de credenciais, exploração de vulnerabilidade,
  malware), com termo casado como evidência, exemplos reais, sinais de
  detecção, mitigações e MITRE ATT&CK quando defensável. É contagem do
  corpus coletado — não telemetria global nem previsão.
- **DEXX Shield** (módulo anti-bomber fundido ao GlobalSOC): detecta sinais
  de zip/decompression bomb em ZIP/TAR **sem extrair** e padrão de
  SMS/call bomber em logs próprios, com score 0–100 explicado, destino
  mascarado e análise em memória com tetos anti-DoS. CLI
  (`globalsoc shield arquivo|logs`), API (`POST /api/shield/archive`,
  `/api/shield/logs`) e seção no dashboard. Somente defesa — nunca cria
  bomber nem gera tráfego. Ver `docs/dexx-shield.md`.
- Dashboard (overview, globo, vulnerabilidades, padrões de ataque, DEXX
  Shield, feed com busca, Source Observatory,
  Security/Compliance/Data Governance) + API REST.
- **Governança** (`/api/governance`): RBAC/MFA opt-in, headers/CSP, rate
  limiting, auditoria encadeada por hash, inventário/classificação,
  retenção com expurgo dry-run e controles com status honesto — sem selo
  de conformidade. Políticas na raiz (`SECURITY_POLICY.md` etc.).
- Backend **FastAPI + Uvicorn** (Python ≥3.11), dashboard servido pela API,
  documentação interativa em `/docs` e OpenAPI em `/openapi.json`.

## Rodar
```bash
pip install -e ".[test,postgres]"                      # FastAPI + driver PG
PYTHONPATH=backend python3 -m globalsoc.cli collect   # coleta real (SQLite)
PYTHONPATH=backend python3 -m globalsoc.cli serve     # http://localhost:8000
# PostgreSQL: defina DATABASE_URL e rode os mesmos comandos (docs/postgresql.md)
# ou: docker compose up --build            (SQLite)
# ou: docker compose --profile postgres up --build   (PostgreSQL)
python3 -m unittest discover -s tests -v
```

## API
`GET /api/health` · `/api/overview` · `/api/sources` ·
`/api/publications?q=` · `/api/vulnerabilities` · `/api/globe` ·
`/api/attack-patterns` · `GET /api/governance` ·
`POST /api/governance/retention/purge` · `POST /api/collect` ·
`POST /api/shield/archive` · `POST /api/shield/logs`

## Roadmap honesto
Fontes "cadastradas" só viram "operacionais" após validar licença, limites e
autenticação e testar o conector. Persistência: PostgreSQL via
`DATABASE_URL`, SQLite como fallback (ver `docs/postgresql.md`).
Próximos passos: pgvector,
OpenSearch, STIX/TAXII, agentes com responsabilidades delimitadas,
backtesting do modelo de priorização. Ver `docs/arquitetura.md`.

Uso exclusivamente defensivo, com informações públicas. Sem varredura de
terceiros, sem execução de malware/payloads.
