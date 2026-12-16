"""Persistência do GlobalSOC: PostgreSQL (DATABASE_URL) ou SQLite (fallback).

Seleção do backend, nesta ordem:
1. ``database_url`` explícito ou caminho ``postgresql://...`` em ``path``;
2. variável de ambiente ``DATABASE_URL`` (se ``path`` não foi dado);
3. SQLite em ``path`` / ``GLOBALSOC_DB`` / ``globalsoc.db`` (padrão, laboratório).

O restante do código (service/app/attack_patterns) usa uma interface mínima
comum aos dois bancos: ``execute(sql, params)`` com placeholders ``?`` (ou
``:nome``), linhas acessíveis por nome e por índice, ``dict(row)``,
``executemany``, ``commit`` e ``close``. A tradução de placeholders e o DDL
de cada dialeto ficam contidos neste módulo; o SQL das consultas é escrito
na forma portável (``ON CONFLICT``, ``COALESCE``, ``CASE``) válida nos dois.
"""
import datetime
import os
import re
import sqlite3
import time

_TABLES = """
CREATE TABLE IF NOT EXISTS sources(id TEXT PRIMARY KEY,name TEXT,country TEXT,region TEXT,organization TEXT,category TEXT,language TEXT,url TEXT,method TEXT,status TEXT,reliability TEXT,last_collected TEXT,last_error TEXT);
CREATE TABLE IF NOT EXISTS publications(id {identity},source_id TEXT,title TEXT,url TEXT,summary TEXT,published_at TEXT,collected_at TEXT,hash TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS vulnerabilities(cve TEXT PRIMARY KEY,vendor TEXT,product TEXT,name TEXT,severity TEXT,cvss DOUBLE PRECISION,epss DOUBLE PRECISION,kev INTEGER DEFAULT 0,date_added TEXT,due_date TEXT,ransomware TEXT,updated_at TEXT);
CREATE TABLE IF NOT EXISTS observations(id {identity},cve TEXT,source_id TEXT,publication_hash TEXT,observed_at TEXT,UNIQUE(cve,publication_hash));
CREATE TABLE IF NOT EXISTS source_runs(id {identity},source_id TEXT,started_at TEXT,finished_at TEXT,items INTEGER,error TEXT);
CREATE TABLE IF NOT EXISTS predictions(id {identity},cve TEXT,score DOUBLE PRECISION,band TEXT,evidence TEXT,uncertainty TEXT,model_version TEXT,created_at TEXT);
CREATE TABLE IF NOT EXISTS audit_events(id {identity},created_at TEXT,actor TEXT,action TEXT,detail TEXT,outcome TEXT,prev_hash TEXT,hash TEXT UNIQUE);
"""
SCHEMA = _TABLES.format(identity="INTEGER PRIMARY KEY")
SCHEMA_POSTGRES = _TABLES.format(
    identity="BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY")

# Ordem respeita as referências lógicas (fontes antes de publicações etc.).
TABLES = ("sources", "publications", "vulnerabilities", "observations",
          "source_runs", "predictions", "audit_events")


def is_postgres_url(value):
    return isinstance(value, str) and value.startswith(
        ("postgresql://", "postgres://"))


class Row(dict):
    """Linha como dict, também acessível por índice (compatível sqlite3.Row)."""

    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


class Cursor:
    def __init__(self, cursor):
        self._cursor = cursor

    @property
    def rowcount(self):
        return self._cursor.rowcount

    def fetchone(self):
        row = self._cursor.fetchone()
        return Row(row) if row is not None else None

    def fetchall(self):
        return [Row(r) for r in self._cursor.fetchall()]

    def __iter__(self):
        return iter(self.fetchall())


_NAMED = re.compile(r"(?<!:):([A-Za-z_][A-Za-z0-9_]*)")


def _to_postgres(sql):
    """Traduz placeholders do estilo SQLite para o psycopg (%s / %(nome)s).

    Só placeholders: o SQL em si é portável. ``%`` literal (ex.: em LIKE)
    precisa ser escapado para o psycopg quando há parâmetros; as consultas
    atuais passam o padrão como parâmetro, sem ``%`` no texto.
    """
    sql = _NAMED.sub(r"%(\1)s", sql)
    return sql.replace("?", "%s")


class Connection:
    """Wrapper fino sobre sqlite3/psycopg com a interface usada no projeto."""

    def __init__(self, raw, backend):
        self._raw = raw
        self.backend = backend  # "sqlite" | "postgres"

    def execute(self, sql, params=()):
        if self.backend == "postgres":
            return Cursor(self._raw.execute(_to_postgres(sql), params))
        return Cursor(self._raw.execute(sql, params))

    def executemany(self, sql, rows):
        rows = list(rows)
        if self.backend == "postgres":
            with self._raw.cursor() as cur:
                cur.executemany(_to_postgres(sql), rows)
        else:
            self._raw.executemany(sql, rows)

    def commit(self):
        self._raw.commit()

    def rollback(self):
        self._raw.rollback()

    def close(self):
        self._raw.close()


def connect(path=None, database_url=None):
    """Abre a conexão e garante o schema (idempotente nos dois bancos)."""
    url = database_url or (path if is_postgres_url(path) else None)
    if url is None and path is None:
        url = os.environ.get("DATABASE_URL") or None
    if url:
        if not is_postgres_url(url):
            raise ValueError(
                "DATABASE_URL deve começar com postgresql:// ou postgres://")
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as e:
            raise RuntimeError(
                "PostgreSQL configurado, mas o driver psycopg não está "
                "instalado. Rode: pip install -e \".[postgres]\" "
                "(ou remova DATABASE_URL para usar o SQLite).") from e
        # Retry curto: no Docker, a aplicação pode subir antes do
        # PostgreSQL aceitar conexões (healthcheck nem sempre basta).
        deadline = time.monotonic() + float(
            os.environ.get("GLOBALSOC_DB_CONNECT_TIMEOUT", "30"))
        while True:
            try:
                raw = psycopg.connect(url, row_factory=dict_row,
                                      connect_timeout=5)
                break
            except psycopg.OperationalError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(1)
        conn = Connection(raw, "postgres")
        for statement in SCHEMA_POSTGRES.split(";"):
            if statement.strip():
                conn.execute(statement)
        conn.commit()
        return conn
    path = path or os.environ.get("GLOBALSOC_DB", "globalsoc.db")
    # check_same_thread=False: a API FastAPI atende em threadpool; o acesso
    # concorrente ao SQLite é serializado pelo lock em app.get_conn.
    raw = sqlite3.connect(path, check_same_thread=False)
    raw.row_factory = sqlite3.Row
    conn = Connection(raw, "sqlite")
    raw.executescript(SCHEMA)
    return conn


def backend_name(path=None, database_url=None):
    """Nome do backend que connect() usaria, sem abrir conexão."""
    if database_url or is_postgres_url(path):
        return "postgres"
    if path is None and os.environ.get("DATABASE_URL"):
        return "postgres"
    return "sqlite"


def now():
    return datetime.datetime.now(
        datetime.timezone.utc).isoformat(timespec="seconds")


def upsert_sources(c, rows):
    # ON CONFLICT DO UPDATE preserva last_collected/last_error (não estão
    # na lista), ao contrário do antigo INSERT OR REPLACE.
    c.executemany(
        "INSERT INTO sources(id,name,country,region,organization,category,"
        "language,url,method,status,reliability) VALUES(:id,:name,:country,"
        ":region,:organization,:category,:language,:url,:method,:status,"
        ":reliability) ON CONFLICT(id) DO UPDATE SET name=excluded.name,"
        "country=excluded.country,region=excluded.region,"
        "organization=excluded.organization,category=excluded.category,"
        "language=excluded.language,url=excluded.url,method=excluded.method,"
        "status=excluded.status,reliability=excluded.reliability", rows)
    c.commit()


def insert_publications(c, pubs):
    new = 0
    for p in pubs:
        cur = c.execute(
            "INSERT INTO publications(source_id,title,url,summary,"
            "published_at,collected_at,hash) VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(hash) DO NOTHING",
            (p["source_id"], p["title"], p["url"], p["summary"],
             p["published_at"], now(), p["hash"]))
        new += cur.rowcount
        for cve in p.get("cves", []):
            c.execute("INSERT INTO vulnerabilities(cve,updated_at) "
                      "VALUES(?,?) ON CONFLICT(cve) DO NOTHING",
                      (cve, now()))
            c.execute("INSERT INTO observations(cve,source_id,"
                      "publication_hash,observed_at) VALUES(?,?,?,?) "
                      "ON CONFLICT(cve,publication_hash) DO NOTHING",
                      (cve, p["source_id"], p["hash"], now()))
    c.commit()
    return new


def upsert_vulnerabilities(c, rows):
    for v in rows:
        c.execute(
            """INSERT INTO vulnerabilities(cve,vendor,product,name,severity,kev,date_added,due_date,ransomware,updated_at)
          VALUES(:cve,:vendor,:product,:name,:severity,:kev,:date_added,:due_date,:ransomware,:u)
          ON CONFLICT(cve) DO UPDATE SET vendor=COALESCE(excluded.vendor,vulnerabilities.vendor),product=COALESCE(excluded.product,vulnerabilities.product),
          name=COALESCE(excluded.name,vulnerabilities.name),severity=COALESCE(excluded.severity,vulnerabilities.severity),
          kev=CASE WHEN excluded.kev>vulnerabilities.kev THEN excluded.kev ELSE vulnerabilities.kev END,
          date_added=COALESCE(excluded.date_added,vulnerabilities.date_added),due_date=COALESCE(excluded.due_date,vulnerabilities.due_date),
          ransomware=COALESCE(excluded.ransomware,vulnerabilities.ransomware),updated_at=excluded.updated_at""",
            {**{"vendor": None, "product": None, "name": None,
                "severity": None, "date_added": None, "due_date": None,
                "ransomware": None},
             **v, "kev": 1 if v.get("kev") else 0, "u": now()})
    c.commit()
    return len(rows)


def migrate_sqlite_to_postgres(sqlite_path, database_url):
    """Copia os dados do SQLite para o PostgreSQL preservando ids e histórico.

    Idempotente por chave (ON CONFLICT DO NOTHING): rodar de novo não duplica.
    Retorna {tabela: linhas copiadas nesta execução}.
    """
    src = connect(sqlite_path)
    dst = connect(database_url=database_url)
    if dst.backend != "postgres":
        raise ValueError("destino da migração precisa ser PostgreSQL")
    report = {}
    try:
        for table in TABLES:
            rows = [dict(r) for r in
                    src.execute(f"SELECT * FROM {table}").fetchall()]
            copied = 0
            for row in rows:
                cols = list(row)
                # OVERRIDING SYSTEM VALUE: permite gravar o id original nas
                # colunas IDENTITY do PostgreSQL.
                overriding = ("OVERRIDING SYSTEM VALUE "
                              if "id" in cols else "")
                conflict = {"sources": "id", "publications": "hash",
                            "vulnerabilities": "cve",
                            "observations": "cve,publication_hash",
                            "source_runs": "id", "predictions": "id",
                            "audit_events": "hash"}.get(table)
                suffix = (f" ON CONFLICT({conflict}) DO NOTHING"
                          if conflict else "")
                cur = dst.execute(
                    f"INSERT INTO {table}({','.join(cols)}) {overriding}"
                    f"VALUES({','.join('?' * len(cols))}){suffix}",
                    tuple(row[c] for c in cols))
                copied += max(cur.rowcount, 0)
            report[table] = copied
        # Reposiciona as sequências IDENTITY acima do maior id migrado.
        for table in ("publications", "observations", "source_runs",
                      "predictions", "audit_events"):
            dst.execute(
                "SELECT setval(pg_get_serial_sequence(?, 'id'), "
                f"COALESCE((SELECT MAX(id) FROM {table}), 1), "
                f"(SELECT MAX(id) IS NOT NULL FROM {table}))", (table,))
        dst.commit()
    except Exception:
        dst.rollback()
        raise
    finally:
        src.close()
        dst.close()
    return report
