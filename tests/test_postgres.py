"""Integração PostgreSQL real + seleção de backend/fallback SQLite.

Os testes contra PostgreSQL rodam quando GLOBALSOC_TEST_DATABASE_URL aponta
para um banco descartável (CI sobe o serviço postgres; localmente, qualquer
PostgreSQL de laboratório). Sem a variável, são pulados — nunca fingem passar.
"""
import os, sys, tempfile, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from globalsoc import db, service
from globalsoc.catalog import sources

TEST_URL = os.environ.get("GLOBALSOC_TEST_DATABASE_URL")


class BackendSelectionTest(unittest.TestCase):
    def test_sqlite_is_default_fallback(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(db.backend_name(), "sqlite")
            c = db.connect(":memory:")
            self.assertEqual(c.backend, "sqlite")
            c.close()

    def test_database_url_selects_postgres(self):
        with mock.patch.dict(
                os.environ, {"DATABASE_URL": "postgresql://u:p@h:5432/db"}):
            self.assertEqual(db.backend_name(), "postgres")
            # Caminho SQLite explícito vence o ambiente (testes/laboratório).
            self.assertEqual(db.backend_name(":memory:"), "sqlite")

    def test_invalid_database_url_rejected(self):
        with self.assertRaises(ValueError):
            db.connect(database_url="mysql://u:p@h/db")

    def test_placeholder_translation(self):
        self.assertEqual(
            db._to_postgres("SELECT * FROM t WHERE a=? AND b=:nome"),
            "SELECT * FROM t WHERE a=%s AND b=%(nome)s")


@unittest.skipUnless(TEST_URL, "GLOBALSOC_TEST_DATABASE_URL não definido")
class PostgresIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.c = db.connect(database_url=TEST_URL)
        self.assertEqual(self.c.backend, "postgres")
        for table in reversed(db.TABLES):
            self.c.execute(f"DELETE FROM {table}")
        self.c.commit()

    def tearDown(self):
        self.c.close()

    def test_sources_upsert_preserves_collection_state(self):
        db.upsert_sources(self.c, sources())
        self.c.execute(
            "UPDATE sources SET last_collected='2026-12-16' WHERE id=?",
            (sources()[0]["id"],))
        self.c.commit()
        db.upsert_sources(self.c, sources())  # de novo: não apaga o estado
        row = self.c.execute(
            "SELECT last_collected FROM sources WHERE id=?",
            (sources()[0]["id"],)).fetchone()
        self.assertEqual(row["last_collected"], "2026-12-16")
        self.assertGreaterEqual(
            self.c.execute("SELECT COUNT(*) FROM sources").fetchone()[0], 30)

    def test_dedup_correlation_and_overview(self):
        db.upsert_sources(self.c, sources())
        pubs = [{"source_id": "sans-isc", "title": "Falha CVE-2026-12345",
                 "url": "https://example.org/a", "summary": "detalhes",
                 "published_at": "2026-12-16", "hash": "h1",
                 "cves": ["CVE-2026-12345"]}]
        self.assertEqual(db.insert_publications(self.c, pubs), 1)
        self.assertEqual(db.insert_publications(self.c, pubs), 0)
        self.assertEqual(self.c.execute(
            "SELECT COUNT(*) FROM observations").fetchone()[0], 1)
        o = service.overview(self.c)
        self.assertEqual(o["publications"], 1)
        self.assertEqual(o["vulnerabilities"], 1)

    def test_vulnerability_upsert_kev_never_regresses(self):
        row = {"cve": "CVE-2026-12345", "vendor": "Acme", "kev": True,
               "ransomware": "Known"}
        db.upsert_vulnerabilities(self.c, [row])
        db.upsert_vulnerabilities(
            self.c, [{"cve": "CVE-2026-12345", "kev": False}])
        v = self.c.execute(
            "SELECT * FROM vulnerabilities WHERE cve=?",
            ("CVE-2026-12345",)).fetchone()
        self.assertEqual(v["kev"], 1)
        self.assertEqual(v["vendor"], "Acme")  # COALESCE preserva
        vulns = service.vulnerabilities(self.c)
        self.assertEqual(vulns[0]["cve"], "CVE-2026-12345")
        self.assertIn("assessment", vulns[0])

    def test_migrate_sqlite_to_postgres_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "origem.db")
            src = db.connect(path)
            db.upsert_sources(src, sources())
            db.insert_publications(src, [{
                "source_id": "sans-isc", "title": "Phishing novo",
                "url": "https://example.org/b", "summary": "s",
                "published_at": "2026-12-16", "hash": "h-mig",
                "cves": ["CVE-2026-99999"]}])
            src.close()
            first = db.migrate_sqlite_to_postgres(path, TEST_URL)
            second = db.migrate_sqlite_to_postgres(path, TEST_URL)
            self.assertEqual(first["publications"], 1)
            self.assertEqual(second["publications"], 0)  # sem duplicar
            self.assertEqual(self.c.execute(
                "SELECT COUNT(*) FROM publications WHERE hash='h-mig'"
            ).fetchone()[0], 1)
            # Sequência IDENTITY reposicionada: insert novo não colide.
            self.assertEqual(db.insert_publications(self.c, [{
                "source_id": "sans-isc", "title": "Outra",
                "url": "https://example.org/c", "summary": "s",
                "published_at": "2026-12-16", "hash": "h-nova",
                "cves": []}]), 1)


if __name__ == "__main__":
    unittest.main()
