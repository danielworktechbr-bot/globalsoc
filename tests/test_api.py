import os, sys, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from fastapi.testclient import TestClient

from globalsoc import __version__, service
from globalsoc.app import create_app


class ApiTest(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(create_app(":memory:"))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)

    def test_health(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), {"status": "ok", "service": "GlobalSOC",
                                    "version": __version__})

    def test_dashboard_served(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("text/html", r.headers["content-type"])
        self.assertIn("GlobalSOC", r.text)

    def test_overview_empty_is_honest(self):
        r = self.client.get("/api/overview")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["publications"], 0)
        self.assertGreaterEqual(body["sources_registered"], 30)
        self.assertGreaterEqual(body["sources_operational"], 10)
        self.assertIn("Não monitora toda a internet", body["coverage_note"])

    def test_sources_catalog(self):
        r = self.client.get("/api/sources")
        self.assertEqual(r.status_code, 200)
        rows = r.json()
        self.assertGreaterEqual(len(rows), 30)
        self.assertTrue(any(s["status"] == "operational" for s in rows))
        self.assertTrue(any(s["country"] == "BR" for s in rows))

    def test_publications_and_vulnerabilities_empty(self):
        self.assertEqual(self.client.get("/api/publications").json(), [])
        self.assertEqual(
            self.client.get("/api/publications", params={"q": "CVE"}).json(), [])
        self.assertEqual(self.client.get("/api/vulnerabilities").json(), [])

    def test_collect_delegates_to_service(self):
        fake = {"cisa-kev": {"items": 3, "error": None}}
        with mock.patch.object(service, "collect", return_value=fake) as m:
            r = self.client.post("/api/collect")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), fake)
        m.assert_called_once()

    def test_not_found_keeps_mvp_shape(self):
        r = self.client.get("/api/nao-existe")
        self.assertEqual(r.status_code, 404)
        self.assertEqual(r.json(), {"error": "not found"})

    def test_openapi_available(self):
        r = self.client.get("/openapi.json")
        self.assertEqual(r.status_code, 200)
        paths = r.json()["paths"]
        for path in ("/api/health", "/api/overview", "/api/sources",
                     "/api/publications", "/api/vulnerabilities", "/api/collect"):
            self.assertIn(path, paths)


if __name__ == "__main__":
    unittest.main()

class GlobeTest(unittest.TestCase):
    def test_globe_real_shape_mocked_source(self):
        import json as _json
        from globalsoc import service as _s
        def fake_fetch(url):
            if "sources/attacks" in url:
                return _json.dumps([{"ip":"1.2.3.4","attacks":10,"count":99,
                    "firstseen":"2026-01-01","lastseen":"2026-12-16"}]).encode()
            return _json.dumps({"ip":{"ascountry":"BR","asname":"TEST-AS"}}).encode()
        _s._globe_cache.update(at=0, data=None)
        g = _s.globe(fetch=fake_fetch, now=10**9)
        self.assertEqual(g["points"][0]["country"], "BR")
        self.assertIsNotNone(g["points"][0]["lat"])
        self.assertIn("sem arcos inventados", g["note"])
