"""DEXX Shield fundido ao GlobalSOC: módulo, API e CLI (somente defesa)."""
import io, json, os, sys, tarfile, tempfile, unittest, zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from fastapi.testclient import TestClient

from globalsoc import shield
from globalsoc.app import create_app
from globalsoc.cli import main as cli_main


def _zip_bytes(entradas):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for nome, conteudo in entradas:
            zf.writestr(nome, conteudo)
    return buf.getvalue()


class ShieldArchiveTest(unittest.TestCase):
    def test_zip_normal_score_baixo(self):
        rel = shield.analisar_arquivo_bytes(
            _zip_bytes([("leiame.txt", "conteudo comum " * 50)]), "amostra.zip")
        self.assertLess(rel.score, 15)
        self.assertEqual(rel.metricas["formato"], "zip")

    def test_taxa_alta_detectada_sem_extrair(self):
        # Amostra pequena e inofensiva (2 MB de zeros) só para a detecção.
        rel = shield.analisar_arquivo_bytes(
            _zip_bytes([("dados.bin", b"\x00" * (2 * 1024 * 1024))]), "x.zip")
        codigos = {a.codigo for a in rel.achados}
        self.assertTrue(codigos & {"TAXA_ALTA", "TAXA_EXTREMA", "TAXA_ELEVADA"})
        self.assertGreaterEqual(rel.score, 15)

    def test_aninhamento_travessia_e_nome_e_so_rotulo(self):
        interno = _zip_bytes([("x.txt", "oi")])
        dados = _zip_bytes([("a.zip", interno), ("b.zip", interno),
                            ("c.zip", interno), ("../fora.txt", "travessia")])
        rel = shield.analisar_arquivo_bytes(dados, "../../etc/amostra.zip")
        codigos = {a.codigo for a in rel.achados}
        self.assertIn("ANINHAMENTO", codigos)
        self.assertIn("TRAVESSIA", codigos)
        self.assertEqual(rel.alvo, "amostra.zip")  # basename, nunca caminho

    def test_tar_com_travessia(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            dados = b"conteudo"
            info = tarfile.TarInfo("../fora.txt")
            info.size = len(dados)
            tf.addfile(info, io.BytesIO(dados))
        rel = shield.analisar_arquivo_bytes(buf.getvalue(), "amostra.tar")
        self.assertEqual(rel.metricas["formato"], "tar")
        self.assertIn("TRAVESSIA", {a.codigo for a in rel.achados})

    def test_formato_desconhecido_nao_extrai(self):
        rel = shield.analisar_arquivo_bytes(b"\x00\x01\x02" * 100, "a.bin")
        self.assertEqual(rel.score, 0)
        self.assertEqual(rel.achados[0].codigo, "FORMATO_NAO_SUPORTADO")


class ShieldLogsTest(unittest.TestCase):
    def test_log_normal_sem_padrao(self):
        linhas = ["timestamp,destino,remetente,canal,hash_conteudo"] + [
            f"2026-12-16T10:{i:02d}:00,destino-001,remetente-a,sms,hash{i}"
            for i in range(0, 60, 10)]
        rel = shield.analisar_logs_texto("\n".join(linhas), "log.csv")
        self.assertLess(rel.score, 15)
        self.assertEqual(rel.metricas["max_eventos_60s_mesmo_destino"], 1)

    def test_rajada_critica_e_destino_mascarado(self):
        linhas = ["timestamp,destino,remetente,canal,hash_conteudo"] + [
            f"2026-12-16T10:00:{i % 60:02d},destino-001,remetente-{i % 25},sms,mesmo-hash"
            for i in range(60)]
        rel = shield.analisar_logs_texto("\n".join(linhas), "log.csv")
        codigos = {a.codigo for a in rel.achados}
        self.assertIn("RAJADA_CRITICA", codigos)
        self.assertIn("MUITOS_REMETENTES", codigos)
        self.assertGreaterEqual(rel.score, 70)
        self.assertNotIn("destino-001", rel.metricas["pior_destino_mascarado"])

    def test_json_e_epoch(self):
        eventos = [{"timestamp": 1_800_000_000 + i, "numero": "destino-9",
                    "origem": "remetente-a", "tipo": "sms"} for i in range(25)]
        rel = shield.analisar_logs_texto(json.dumps(eventos), "log.json")
        self.assertIn("RAJADA_ALTA", {a.codigo for a in rel.achados})

    def test_log_sem_colunas_validas(self):
        with self.assertRaises(ValueError):
            shield.analisar_logs_texto("foo,bar\n1,2\n", "ruim.csv")


class ShieldApiTest(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(create_app(":memory:"))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)

    def test_api_archive(self):
        dados = _zip_bytes([("a.txt", "conteudo comum")])
        r = self.client.post("/api/shield/archive", content=dados,
                             headers={"X-Filename": "ok.zip"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["tipo"], "arquivo")
        self.assertIn("score", r.json())

    def test_api_logs_e_vazio_e_grande(self):
        csv = "timestamp,destino\n2026-12-16T10:00:00,destino-1\n"
        r = self.client.post("/api/shield/logs", content=csv.encode(),
                             headers={"X-Filename": "log.csv"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["tipo"], "logs")
        self.assertEqual(self.client.post(
            "/api/shield/archive", content=b"").status_code, 400)
        grande = b"x" * (5 * 1024 * 1024 + 1)
        self.assertEqual(self.client.post(
            "/api/shield/logs", content=grande).status_code, 413)

    def test_dashboard_tem_secao_shield(self):
        self.assertIn("DEXX Shield", self.client.get("/").text)


class ShieldCliTest(unittest.TestCase):
    def test_cli_shield_arquivo_e_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            caminho = os.path.join(tmp, "ok.zip")
            with open(caminho, "wb") as f:
                f.write(_zip_bytes([("a.txt", "conteudo comum")]))
            self.assertEqual(cli_main(["shield", "arquivo", caminho, "--json"]), 0)
            log = os.path.join(tmp, "log.csv")
            linhas = ["timestamp,destino,remetente,canal"] + [
                f"2026-12-16T10:00:{i % 60:02d},destino-1,rem-{i},sms"
                for i in range(80)]
            with open(log, "w", encoding="utf-8") as f:
                f.write("\n".join(linhas))
            self.assertEqual(cli_main(["shield", "logs", log]), 2)
            self.assertEqual(
                cli_main(["shield", "arquivo", "/nao/existe.zip"]), 1)


if __name__ == "__main__":
    unittest.main()
