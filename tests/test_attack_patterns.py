import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from fastapi.testclient import TestClient

from globalsoc import attack_patterns, db
from globalsoc.app import create_app
from globalsoc.catalog import sources


def ids(title, summary=""):
    return {h["pattern_id"] for h in attack_patterns.classify_text(title, summary)}


class ClassifyTest(unittest.TestCase):
    def test_english_terms_with_evidence(self):
        hits = attack_patterns.classify_text(
            "Multiple Stages Phishing with Lure", "A phishing email was received")
        self.assertEqual([h["pattern_id"] for h in hits], ["phishing"])
        self.assertEqual(hits[0]["confidence"], "alta")  # termo no título
        self.assertIn({"term": "phishing", "field": "title"},
                      hits[0]["matched_terms"])

    def test_portuguese_terms_and_accents(self):
        self.assertIn("ransomware", ids("Ransomware: boas práticas de proteção"))
        self.assertIn("privilege-escalation",
                      ids("Falha permite escalação de privilégio no Windows"))
        self.assertIn("ddos", ids("Ataque de negação de serviço derruba site"))
        self.assertIn("bomber-abuse", ids("Chuva de SMS: o que fazer"))
        self.assertIn("credential-theft-reuse",
                      ids("Senhas vazadas são reusadas", "credential stuffing em alta"))
        self.assertIn("vulnerability-exploitation",
                      ids("Vulnerabilidade explorada ativamente"))
        self.assertIn("malware", ids("Novo software malicioso rouba dados"))

    def test_summary_only_is_medium_confidence(self):
        hits = attack_patterns.classify_text(
            "Shopping scams", "fake discounts and phishing sites")
        self.assertEqual(hits[0]["confidence"], "média")

    def test_multi_label_infostealer(self):
        found = ids("Amatera: how the prolific infostealer works")
        self.assertIn("malware", found)
        self.assertIn("credential-theft-reuse", found)

    def test_no_classification_for_generic_or_unrelated(self):
        self.assertEqual(ids("Cursos: agenda 2027 e processo seletivo"), set())
        # "golpe" genérico e divulgação de vulnerabilidade não contam
        self.assertEqual(ids("Novos fascículos sobre golpes"), set())
        self.assertEqual(ids("Vendor discloses a critical vulnerability"), set())
        # bomber sem contexto de SMS/ligação/e-mail não conta
        self.assertEqual(ids("The bomber aircraft museum opens"), set())

    def test_advisory_hypothetical_dos_is_not_ddos(self):
        self.assertNotIn("ddos", ids(
            "Siemens Polarion",
            "vulnerabilities that could allow attackers to cause denial of service"))

    def test_negation_guard(self):
        self.assertNotIn("vulnerability-exploitation", ids(
            "Apple Patches",
            "None of the vulnerabilities are labeled as already exploited."))
        self.assertIn("vulnerability-exploitation", ids(
            "KEV", "added based on evidence of active exploitation"))


PUBS = [
    {"source_id": "cert-br", "title": "Ransomware: boas práticas",
     "url": "https://example.org/1", "summary": "Proteção e resposta",
     "published_at": "2026-12-01", "hash": "h1"},
    {"source_id": "sans-isc", "title": "Phishing stages",
     "url": "https://example.org/2", "summary": "phishing email",
     "published_at": "2026-12-02", "hash": "h2"},
    {"source_id": "eset", "title": "Inbox flooded? Email bombing explained",
     "url": "https://example.org/3", "summary": "sign-up messages",
     "published_at": "2026-12-03", "hash": "h3"},
    {"source_id": "cert-br", "title": "Cursos 2027",
     "url": "https://example.org/4", "summary": "agenda",
     "published_at": "2026-12-04", "hash": "h4"},
]


class ReportTest(unittest.TestCase):
    def test_counts_from_isolated_db(self):
        c = db.connect(":memory:")
        db.upsert_sources(c, sources())
        db.insert_publications(c, PUBS)
        r = attack_patterns.analyze_db(c)
        self.assertEqual(r["corpus"],
                         {"publications": 4, "classified": 3, "unclassified": 1})
        by_id = {p["id"]: p for p in r["patterns"]}
        self.assertEqual(len(by_id), 8)
        self.assertEqual(by_id["ransomware"]["count"], 1)
        self.assertEqual(by_id["phishing"]["count"], 1)
        self.assertEqual(by_id["bomber-abuse"]["count"], 1)
        self.assertEqual(by_id["ddos"]["count"], 0)
        self.assertEqual(by_id["privilege-escalation"]["count"], 0)
        ex = by_id["ransomware"]["examples"][0]
        self.assertEqual(ex["title"], "Ransomware: boas práticas")
        self.assertEqual(ex["source_id"], "cert-br")
        self.assertTrue(ex["source"])  # nome da fonte via JOIN
        self.assertEqual(ex["url"], "https://example.org/1")
        self.assertIn("Não é telemetria", r["note"])
        for p in r["patterns"]:
            self.assertTrue(p["detection_signals"] and p["mitigations"])
            self.assertTrue(p["limitations"])

    def test_empty_corpus_is_honest(self):
        r = attack_patterns.analyze_publications([])
        self.assertEqual(r["corpus"]["publications"], 0)
        self.assertTrue(all(p["count"] == 0 and p["examples"] == []
                            for p in r["patterns"]))


class EndpointTest(unittest.TestCase):
    def test_endpoint_empty(self):
        with TestClient(create_app(":memory:")) as client:
            r = client.get("/api/attack-patterns")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["corpus"]["publications"], 0)
        self.assertEqual(len(body["patterns"]), 8)

    def test_endpoint_populated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "test.db")
            c = db.connect(path)
            db.upsert_sources(c, sources())
            db.insert_publications(c, PUBS)
            c.close()
            with TestClient(create_app(path)) as client:
                r = client.get("/api/attack-patterns")
                self.assertIn("/api/attack-patterns",
                              client.get("/openapi.json").json()["paths"])
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["corpus"],
                         {"publications": 4, "classified": 3, "unclassified": 1})
        counts = {p["id"]: p["count"] for p in body["patterns"]}
        self.assertEqual(counts["ransomware"], 1)
        self.assertEqual(counts["bomber-abuse"], 1)


if __name__ == "__main__":
    unittest.main()
