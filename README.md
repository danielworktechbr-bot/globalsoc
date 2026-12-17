# GlobalSOC — Threat Intelligence defensivo, com evidência

**Da fonte pública à decisão de remediação: o que corrigir primeiro, por quê — e com qual incerteza.**

Centro de inteligência cibernética **defensivo** baseado em fontes públicas (OSINT/CTI), com globo 3D, padrões de ataque e defesa anti-bomber. Coleta, normaliza, deduplica e correlaciona CVEs entre fontes e prioriza vulnerabilidades com evidências explicáveis — para o time corrigir o risco certo, em vez de triar ruído.

> **Honesto por desenho:** cobertura real = fontes operacionais listadas no Source Observatory.
> O GlobalSOC **não** monitora toda a internet. Sem coleta, o dashboard mostra estado vazio — sem dado inventado.

## Números que importam

| Indicador | Hoje |
|---|---|
| Fontes cadastradas | **42** |
| Fontes operacionais (conector implementado e testado) | **12** |
| Padrões de ataque classificados | **8** |
| Testes automatizados | **63** |
| Prioridade de remediação | **P0–P3** (KEV + EPSS + CVSS + diversidade de fontes + ransomware) |
| Stack | **FastAPI + PostgreSQL** (SQLite como fallback) |
| Interface | Dashboard PT/EN |

## Por que o GlobalSOC é diferente

- **Sem dado inventado.** Sem coleta, estado vazio; sem arcos decorativos no globo; sem recurso futuro vendido como presente.
- **Cobertura declarada, não prometida.** 42 fontes cadastradas, 12 operacionais — e o Source Observatory mostra quais são, com proveniência e estado de cada uma.
- **Globo honesto.** Só origem–destino reportado por sensores reais (SANS ISC/DShield), sem destino publicado e sem arcos inventados.
- **Decisão explicável.** Cada P0–P3 carrega evidências, incerteza e horizonte — não é uma caixa-preta nem uma certeza.
- **Governança de verdade.** RBAC/MFA opt-in, auditoria encadeada por hash e políticas publicadas no repositório.

## O que funciona hoje

- **42 fontes cadastradas, 12 operacionais:** CISA KEV, FIRST EPSS, NVD, OSV, GitHub Advisories, CISA Advisories, CERT.br, SANS ISC, Unit 42, ESET, Kaspersky e NCSC UK.
- Coleta real RSS/JSON/REST com allowlist anti-SSRF, timeout e teto de tamanho.
- Normalização, deduplicação e correlação de CVEs entre fontes.
- **Priorização P0–P3** a partir de KEV (exploração conhecida), EPSS (probabilidade), CVSS (severidade), diversidade de fontes e uso em ransomware — com evidências, incerteza e horizonte. Não é certeza de exploração.
- **Globo 3D honesto:** ataques em tempo real origem–destino reportados por sensores SANS ISC/DShield (`/api/globe`, cache de 5 min, país aproximado por registro AS; destino não publicado; sem arcos inventados).
- **8 padrões de ataque:** DDoS, escalação de privilégio, phishing, bomber, ransomware, roubo/reuso de credenciais, exploração de vulnerabilidade e malware — com evidências, confiança, mitigação e playbook defensivo.
- **DEXX Shield (anti-bomber):** detecta zip/decompression bomb (ZIP/TAR) sem extrair e padrão de SMS/call bomber nos seus próprios logs, com score, destino mascarado e análise em memória com tetos anti-DoS. CLI `globalsoc shield arquivo.zip` / `globalsoc shield logs.txt`, API `POST /api/shield/archive` e `POST /api/shield/logs`, e seção no dashboard. Somente defesa: não gera tráfego nem envia mensagens.
- **Governança e segurança:** RBAC/MFA opt-in, headers/CSP, rate limiting, auditoria encadeada por hash, inventário/classificação de dados, retenção com expurgo em dry-run, controles de ataque e selo de conformidade. Políticas em `SECURITY.md`, `PRIVACY.md`, `DATA_GOVERNANCE.md`, `RESPONSIBLE_AI.md`, `THREAT_MODEL.md` e `COMPLIANCE.md`.
- **Persistência:** PostgreSQL via `DATABASE_URL` (SQLite como fallback), com migração de publicações/vulnerabilidades/auditoria e exportação JSON/CSV.
- Dashboard PT/EN, API REST e health check.
- **63 testes automatizados** (`unittest`).

## Arquitetura

- **Backend:** FastAPI (Python), API REST.
- **Dados:** PostgreSQL via `DATABASE_URL`; SQLite como fallback local.
- **Coleta:** conectores RSS/JSON/REST com allowlist anti-SSRF, timeout e teto de tamanho.
- **Acesso e trilha:** RBAC/MFA opt-in e auditoria encadeada por hash.

## Rodando localmente

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
globalsoc collect
globalsoc serve --port 8000
```

Docker:

```bash
docker compose up --build
```

Testes (63 testes):

```bash
python -m unittest discover -s tests -v
```

## API principal

- `GET /api/health`
- `GET /api/overview`
- `GET /api/sources` (Source Observatory: proveniência e estado)
- `GET /api/publications`
- `GET /api/vulnerabilities`
- `GET /api/globe`
- `GET /api/attack-patterns`
- `GET /api/governance`
- `POST /api/shield/archive` e `POST /api/shield/logs` (DEXX Shield)

## Roadmap

> Direção planejada, **não** recurso entregue. Nada abaixo está disponível hoje, salvo onde indicado como já existente.

- **Motor de decisão SSVC/BOD:** evoluir a fila P0–P3 para decisões no espírito do SSVC (Stakeholder-Specific Vulnerability Categorization) e de prazos de remediação como os das Binding Operational Directives (BOD) da CISA — decisão e prazo explícitos, não só score.
- **Contexto de ativos:** correlacionar CVEs com os ativos e a exposição de cada organização, para priorizar pelo que ela realmente usa.
- **Sigma/STIX:** gerar/exportar detecções Sigma e interoperar via STIX/TAXII, para a inteligência fluir para SIEMs e plataformas parceiras.
- **Brasil:** aprofundar o contexto brasileiro. O CERT.br já é fonte operacional hoje; o roadmap amplia fontes e leitura local.
- **Mais fontes operacionais:** fontes cadastradas só viram operacionais após validar licença, limites e autenticação — e testar o conector.
- **Plataforma:** pgvector, OpenSearch, agentes delimitados e backtesting da priorização.

## Limites honestos

- Cobertura = as 12 fontes operacionais; as demais estão cadastradas, **não** operacionais.
- Sem coleta, dashboard e globo mostram estado vazio — por desenho.
- P0–P3 apoia a decisão com evidência e incerteza; não é certeza de exploração nem substitui o julgamento do time.
- SSVC/BOD, contexto de ativos e Sigma/STIX são roadmap.

## Uso defensivo

O GlobalSOC existe para **defesa**: priorizar correções, entender padrões e proteger ambientes. Não é ferramenta de ataque, exploração ou varredura ofensiva, e o DEXX Shield não gera tráfego nem envia mensagens.
