# GlobalSOC — Threat Intelligence defensivo, com evidência

**Da fonte pública à decisão de remediação: o que corrigir primeiro, por quê — e o que ainda não sabemos.**

O GlobalSOC é um centro de inteligência cibernética **defensivo**, baseado em fontes públicas (OSINT/CTI). Ele coleta, normaliza, deduplica e correlaciona CVEs entre fontes e prioriza vulnerabilidades com evidências explicáveis — para que times de segurança gastem o tempo corrigindo o risco certo, e não triando ruído.

> **Honesto por desenho:** cobertura real = fontes operacionais listadas no Source Observatory.
> O GlobalSOC **não** monitora toda a internet e não inventa dados: sem coleta, o dashboard mostra estado vazio.

## O problema

Advisories, catálogos de exploração e scores chegam de dezenas de fontes, em formatos diferentes e sem dizer o que fazer primeiro. O GlobalSOC junta essas peças em uma fila de prioridade **P0–P3** sustentada por sinais verificáveis — exploração conhecida (KEV), probabilidade de exploração (EPSS) e severidade (CVSS) — em vez de uma lista infinita ordenada só por gravidade teórica.

## Números que importam

| Indicador | Hoje (v0.4.0) |
|---|---|
| Fontes cadastradas | **42** |
| Fontes operacionais (conector implementado e testado) | **12** |
| Padrões de ataque detectados | **8** |
| Testes automatizados | **63** |
| Prioridade de remediação | **P0–P3** (KEV + EPSS + CVSS) |
| Interface | PT/EN |
| Stack | FastAPI + PostgreSQL (SQLite como fallback local) |

## Por que o GlobalSOC é diferente

- **Sem dado inventado.** O que não foi coletado aparece como vazio — nunca como número plausível.
- **Cobertura declarada, não prometida.** 42 fontes estão cadastradas; só as 12 operacionais contam como cobertura, e o Source Observatory mostra quais são.
- **Globo honesto.** O globo 3D usa apenas IPs de origem reais do DShield (SANS ISC), com geolocalização por país. Sem coleta, ele fica vazio — sem arcos decorativos nem "ataques" simulados.
- **Decisão explicável.** Cada prioridade P0–P3 vem dos sinais que a geraram (KEV, EPSS, CVSS), não de uma caixa-preta.
- **Roadmap separado do entregue.** O que está em avaliação ou planejado é rotulado como tal (veja o roadmap) — nada de recurso futuro vendido como presente.

## O que funciona hoje (v0.4.0)

### Coleta e fontes

- **42 fontes cadastradas, 12 operacionais:** CISA KEV, FIRST EPSS, NVD, OSV, GitHub Advisories, CISA Advisories, CERT.br, SANS ISC, Unit 42, ESET, Kaspersky e NCSC UK.
- Coleta real RSS/JSON/REST com allowlist anti-SSRF, timeout e teto de tamanho.
- Normalização, deduplicação e correlação de CVEs entre fontes.

### Priorização de vulnerabilidades

- **KEV** (exploração conhecida), **EPSS** (probabilidade) e **CVSS** (severidade) combinados em prioridade **P0–P3**:

  | Prioridade | Critério |
  |---|---|
  | **P0** | KEV + (EPSS ≥ 0,5 ou CVSS ≥ 9) |
  | **P1** | KEV, ou EPSS ≥ 0,5, ou CVSS ≥ 9 |
  | **P2** | CVSS ≥ 7 ou EPSS ≥ 0,1 |
  | **P3** | Demais casos |

- Busca e detalhe de CVE com evidências por fonte.

### Visualização e padrões de ataque

- **Globo 3D honesto** (DShield/SANS ISC): somente IPs de origem reais, geolocalizados por país.
- **8 padrões de ataque** detectados sobre os dados coletados:

  | # | Padrão |
  |---|---|
  | 1 | Exploração em massa |
  | 2 | Exploração silenciosa |
  | 3 | Cadeia de supply-chain |
  | 4 | Tempestade de ransomware |
  | 5 | Onda de zero-days |
  | 6 | Escalada de privilégio |
  | 7 | Alvo Brasil |
  | 8 | Eco de botnet |

### Defesa: DEXX Shield

- **DEXX Shield** anti-bomber: rate-limit por IP, banimento automático e honeypot.

### Governança e operação

- **RBAC** com papéis `viewer` / `analyst` / `admin`.
- **Auditoria** de ações administrativas.
- Dashboard PT/EN, API REST e health check.
- Persistência **PostgreSQL** (com `DATABASE_URL`) ou **SQLite** (fallback local).

## Arquitetura

- **Backend:** FastAPI (Python), API REST.
- **Dados:** PostgreSQL em produção; SQLite para desenvolvimento local sem configuração.
- **Coleta:** conectores RSS/JSON/REST com allowlist anti-SSRF, timeout e limite de tamanho de resposta.
- **Acesso:** RBAC (`viewer`/`analyst`/`admin`) e trilha de auditoria de ações administrativas.
- **Qualidade:** **63 testes automatizados** (`unittest`).

## Rodando localmente

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Variáveis de ambiente principais:

- `DATABASE_URL` — PostgreSQL (sem ela, usa SQLite local).
- `ADMIN_USERNAME` / `ADMIN_PASSWORD` — administrador inicial.
- `SESSION_SECRET` — segredo de sessão.

Testes:

```bash
python -m unittest discover -s tests
```

## API principal

| Rota | Descrição |
|---|---|
| `GET /health` | Health check |
| `GET /api/sources` | Fontes e estado operacional (Source Observatory) |
| `GET /api/vulns` | Vulnerabilidades priorizadas (P0–P3) |
| `GET /api/vulns/{cve}` | Detalhe de CVE com evidências por fonte |
| `GET /api/globe` | Pontos do globo (IPs reais DShield) |
| `GET /api/patterns` | Padrões de ataque detectados |
| `POST /api/collect` | Dispara coleta (admin) |

## Roadmap

> Itens abaixo são **direção planejada**, não recursos entregues. Nada aqui deve ser lido como disponível na v0.4.0.

- **Motor de decisão SSVC/BOD:** evoluir a fila P0–P3 para decisões no espírito do SSVC (Stakeholder-Specific Vulnerability Categorization) e de prazos de remediação como os das Binding Operational Directives (BOD) da CISA — decisão e prazo explícitos, não só score.
- **Contexto de ativos:** correlacionar CVEs com os ativos e a exposição de cada organização, para priorizar pelo que ela realmente usa.
- **Sigma/STIX:** gerar/exportar detecções Sigma e interoperar via STIX/TAXII (hoje em avaliação), para a inteligência fluir para SIEMs e plataformas parceiras.
- **Brasil:** aprofundar o contexto brasileiro — CERT.br já é fonte operacional e o padrão "Alvo Brasil" já existe; o roadmap amplia fontes e leitura local.
- **Mais fontes operacionais:** tirar conectores do cadastro (42) para operação (hoje 12), um a um, com teste.
- **Operação:** persistir auditoria, agendador de coleta e testes E2E.

## Limites honestos

- Cobertura = as 12 fontes operacionais; as demais 30 estão cadastradas, **não** operacionais.
- Sem coleta, dashboard e globo mostram estado vazio — por desenho.
- Priorização P0–P3 apoia a decisão; não substitui o julgamento do time nem garante ausência de risco.
- STIX/TAXII está em avaliação; Sigma, SSVC/BOD e contexto de ativos são roadmap.

## Uso defensivo

O GlobalSOC existe para **defesa**: priorizar correções, entender padrões e proteger ambientes. Não é ferramenta de ataque, exploração ou varredura ofensiva.

---

**Status:** v0.4.0 — 42 fontes cadastradas, 12 operacionais, 8 padrões, 63 testes.
