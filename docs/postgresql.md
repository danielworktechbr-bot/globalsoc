# PostgreSQL

Estado atual: **o GlobalSOC persiste em PostgreSQL quando `DATABASE_URL`
está definido**; sem a variável, continua em SQLite (`GLOBALSOC_DB`,
padrão `globalsoc.db`) como fallback de laboratório/testes rápidos.
Os dois backends compartilham o mesmo código: o SQL é portável
(`ON CONFLICT`, `COALESCE`, `CASE`) e a tradução de placeholders/DDL fica
contida em `backend/globalsoc/db.py`.

## Usar PostgreSQL

```bash
pip install -e ".[postgres]"          # driver psycopg 3
export DATABASE_URL=postgresql://globalsoc:SENHA@localhost:5432/globalsoc
PYTHONPATH=backend python3 -m globalsoc.cli stats    # mostra "database": "postgres"
PYTHONPATH=backend python3 -m globalsoc.cli collect
PYTHONPATH=backend python3 -m globalsoc.cli serve
```

O schema é criado de forma idempotente na primeira conexão
(`BIGINT GENERATED ALWAYS AS IDENTITY`, `UNIQUE` em `publications.hash` e
`observations(cve, publication_hash)`). Sem `DATABASE_URL`, nenhum driver é
necessário e nada muda no fluxo SQLite.

## Docker Compose (aplicação + PostgreSQL)

```bash
cp .env.example .env   # defina POSTGRES_PASSWORD no .env (nunca commitar)
docker compose --profile postgres up --build
```

No perfil `postgres`, o serviço da aplicação recebe `DATABASE_URL`
apontando para o serviço `postgres` (PostgreSQL 16, healthcheck
`pg_isready`); a conexão inicial tem retry de até 30s
(`GLOBALSOC_DB_CONNECT_TIMEOUT`) para tolerar o banco ainda subindo. Sem o perfil,
`docker compose up` continua SQLite no volume `globalsoc-data`.

## Migrar os dados existentes do SQLite

```bash
export DATABASE_URL=postgresql://globalsoc:SENHA@localhost:5432/globalsoc
PYTHONPATH=backend python3 -m globalsoc.cli migrate --from-sqlite globalsoc.db
```

Copia todas as tabelas preservando ids, proveniência (fonte, hash, datas)
e histórico; é idempotente (conflitos são ignorados, rodar de novo não
duplica) e reposiciona as sequências IDENTITY acima do maior id migrado.

## Testes

A suíte roda contra SQLite por padrão. Os testes de integração PostgreSQL
(`tests/test_postgres.py`) rodam quando `GLOBALSOC_TEST_DATABASE_URL`
aponta para um banco descartável — o CI sobe um serviço PostgreSQL 16 e
executa a suíte completa contra os dois backends:

```bash
GLOBALSOC_TEST_DATABASE_URL=postgresql://... python3 -m unittest discover -s tests -v
```

## Limites honestos

- Uma conexão por requisição (sem pool): suficiente para o volume atual;
  pool do psycopg entra quando houver concorrência que justifique.
- `pgvector`/busca semântica ainda não: é o próximo passo sobre esta base.
- Coletas concorrentes escrevendo ao mesmo tempo são seguras no
  PostgreSQL; no SQLite continuam serializadas por lock.
