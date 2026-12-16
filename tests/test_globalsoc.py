import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from globalsoc import collectors, db, service
from globalsoc.catalog import sources, operational
from globalsoc.intelligence import assess

RSS = b"""<?xml version="1.0"?><rss><channel>
<item><title>Falha CVE-2026-12345 explorada</title><link>https://example.org/a</link>
<description>Detalhes &lt;b&gt;tecnicos&lt;/b&gt;</description><pubDate>Wed, 16 Dec 2026</pubDate></item>
<item><title>Sem link</title></item></channel></rss>"""
KEV = json.dumps({"vulnerabilities":[{"cveID":"CVE-2026-12345","vendorProject":"Acme","product":"Gateway",
 "vulnerabilityName":"RCE","dateAdded":"2026-12-16","dueDate":"2027-01-06","knownRansomwareCampaignUse":"Known"}]}).encode()

class T(unittest.TestCase):
    def test_catalog(self):
        self.assertGreaterEqual(len(sources()), 30)
        self.assertGreaterEqual(len(operational()), 10)
        self.assertTrue(any(s["country"]=="BR" for s in operational()))
    def test_parse_feed_and_cve(self):
        pubs = collectors.parse_feed(RSS, "sans-isc")
        self.assertEqual(len(pubs), 1); self.assertEqual(pubs[0]["cves"], ["CVE-2026-12345"])
    def test_parse_kev(self):
        v = collectors.parse_kev(KEV); self.assertTrue(v[0]["kev"]); self.assertEqual(v[0]["vendor"], "Acme")
    def test_ssrf_guard(self):
        with self.assertRaises(ValueError): collectors.guard_url("https://169.254.169.254/latest")
        with self.assertRaises(ValueError): collectors.guard_url("http://www.cisa.gov/x")
        collectors.guard_url("https://www.cisa.gov/x")
    def test_dedup_and_correlation(self):
        c = db.connect(":memory:"); db.upsert_sources(c, sources())
        pubs = collectors.parse_feed(RSS, "sans-isc")
        self.assertEqual(db.insert_publications(c, pubs), 1)
        self.assertEqual(db.insert_publications(c, pubs), 0)  # deduplicado
        self.assertEqual(c.execute("SELECT COUNT(*) FROM observations").fetchone()[0], 1)
    def test_assess_explainable(self):
        a = assess({"cve":"CVE-2026-12345","kev":1,"epss":0.5,"cvss":9.8,"ransomware":"Known"}, 2)
        self.assertEqual(a["band"], "P0"); self.assertGreaterEqual(len(a["evidence"]), 4)
        b = assess({"cve":"CVE-2026-99999"})
        self.assertEqual(b["uncertainty"], "alta"); self.assertEqual(b["score"], 0)
    def test_overview_empty_is_honest(self):
        c = db.connect(":memory:"); db.upsert_sources(c, sources())
        o = service.overview(c); self.assertEqual(o["publications"], 0)
        self.assertIn("Não monitora toda a internet", o["coverage_note"])
if __name__ == "__main__": unittest.main()
