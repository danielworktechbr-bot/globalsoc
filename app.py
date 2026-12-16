"""API FastAPI + dashboard estático do GlobalSOC.

Mantém o contrato REST do MVP (mesmos caminhos e formatos de resposta):
GET /, /api/health, /api/overview, /api/sources, /api/publications,
/api/vulnerabilities, /api/globe, /api/attack-patterns, POST /api/collect
e o módulo DEXX Shield (POST /api/shield/archive, /api/shield/logs).

Persistência: PostgreSQL quando DATABASE_URL está definido; sem ele,
SQLite (GLOBALSOC_DB) como fallback de laboratório. Ver docs/postgresql.md.
"""
import os
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager

import uvicorn
from fastapi import Depends, FastAPI, Query, Request
from fastapi.responses import FileResponse, JSONResponse

from . import __version__, db, governance, service, shield
from .catalog import sources

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
DASHBOARD = os.path.join(ROOT, "frontend", "index.html")


def create_app(db_path=None, database_url=None):
    """Factory da aplicação (permite testes com banco temporário isolado)."""

    @asynccontextmanager
    async def lifespan(app):
        conn = db.connect(db_path, database_url=database_url)
        try:
            db.upsert_sources(conn, sources())
        finally:
            # Banco em memória só existe nesta conexão: mantém viva no estado.
            if db_path == ":memory:":
                app.state.memory_conn = conn
            else:
                conn.close()
        yield
        memory_conn = getattr(app.state, "memory_conn", None)
        if memory_conn is not None:
            memory_conn.close()

    app = FastAPI(
        title="GlobalSOC",
        description=(
            "Inteligência cibernética defensiva a partir de fontes públicas "
            "(OSINT/CTI). Cobertura real = fontes operacionais; não monitora "
            "toda a internet."
        ),
        version=__version__,
        lifespan=lifespan,
    )
    app.state.db_path = db_path
    app.state.database_url = database_url
    app.state.db_backend = db.backend_name(db_path, database_url)
    app.state.db_lock = threading.Lock()
    app.state.rate_buckets = defaultdict(deque)
    app.state.rate_lock = threading.Lock()

    # --- Segurança transversal: headers, CSP, rate limiting --------------
    # Dashboard é um HTML único com script/style inline (sem CDN), por isso
    # 'unsafe-inline' só para script/style do próprio documento; todo o
    # resto é 'self'/none. Rate limit em memória por IP+rota (por processo).
    def _rate_limit(request):
        try:
            limit = int(os.environ.get("GLOBALSOC_RATE_LIMIT_PER_MIN", "120"))
        except ValueError:
            limit = 120
        if request.url.path == "/api/collect":
            limit = min(limit, 6)
        if request.url.path.startswith("/api/shield/"):
            limit = min(limit, 20)
        if limit <= 0:
            return False
        now = time.monotonic()
        key = ((request.client.host if request.client else "?"),
               request.url.path)
        with app.state.rate_lock:
            bucket = app.state.rate_buckets[key]
            while bucket and now - bucket[0] > 60:
                bucket.popleft()
            if len(bucket) >= limit:
                return True
            bucket.append(now)
        return False

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        if _rate_limit(request):
            response = JSONResponse({"error": "rate limit exceeded"},
                                    status_code=429)
        else:
            response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=()")
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; "
            "form-action 'self'")
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        if request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = \
                "max-age=31536000; includeSubDomains"
        return response

    # --- RBAC/MFA (exigido quando tokens estão configurados) --------------
    def require_role(minimum):
        def dependency(request: Request):
            if not governance.auth_enabled():
                return "lab"  # sem tokens: laboratório local documentado
            token = request.headers.get("x-api-key") or ""
            auth = request.headers.get("authorization", "")
            if auth.lower().startswith("bearer "):
                token = auth[7:]
            role = governance.role_for_token(token)
            if not governance.role_allows(role, minimum):
                return JSONResponse({"error": "unauthorized"},
                                    status_code=401)
            if minimum == "admin" and not governance.totp_valid(
                    request.headers.get("x-totp")):
                return JSONResponse({"error": "mfa required"},
                                    status_code=401)
            return role
        return dependency

    def get_conn(request: Request):
        """Uma conexão por requisição.

        SQLite é serializado por lock (escrita única); PostgreSQL atende
        requisições concorrentes sem lock, uma conexão por requisição.
        """
        if request.app.state.db_backend == "postgres":
            conn = db.connect(database_url=request.app.state.database_url)
            try:
                db.upsert_sources(conn, sources())
                yield conn
            finally:
                conn.close()
            return
        with request.app.state.db_lock:
            memory_conn = getattr(request.app.state, "memory_conn", None)
            if memory_conn is not None:
                db.upsert_sources(memory_conn, sources())
                yield memory_conn
                return
            conn = db.connect(request.app.state.db_path)
            try:
                db.upsert_sources(conn, sources())
                yield conn
            finally:
                conn.close()

    @app.exception_handler(404)
    async def not_found(request: Request, exc):
        # Preserva o formato de erro do MVP.
        return JSONResponse({"error": "not found"}, status_code=404)

    @app.get("/", include_in_schema=False)
    @app.get("/index.html", include_in_schema=False)
    def dashboard():
        return FileResponse(DASHBOARD, media_type="text/html; charset=utf-8")

    @app.get("/api/health", tags=["sistema"])
    def health():
        return {"status": "ok", "service": "GlobalSOC", "version": __version__}

    @app.get("/api/overview", tags=["inteligência"])
    def overview(conn=Depends(get_conn)):
        return service.overview(conn)

    @app.get("/api/sources", tags=["fontes"])
    def list_sources(conn=Depends(get_conn)):
        return [dict(r) for r in conn.execute(
            "SELECT * FROM sources ORDER BY status DESC, region, name")]

    @app.get("/api/publications", tags=["inteligência"])
    def publications(q: str = Query(default="", max_length=200),
                     conn=Depends(get_conn)):
        term = f"%{q}%"
        return [dict(r) for r in conn.execute(
            "SELECT * FROM publications WHERE LOWER(title) LIKE LOWER(?) "
            "OR LOWER(summary) LIKE LOWER(?) "
            "ORDER BY collected_at DESC LIMIT 100", (term, term))]

    @app.get("/api/vulnerabilities", tags=["inteligência"])
    def vulnerabilities(conn=Depends(get_conn)):
        return service.vulnerabilities(conn)

    @app.get("/api/attack-patterns", tags=["inteligência"])
    def attack_patterns(conn=Depends(get_conn)):
        # Classificação defensiva por palavras-chave do corpus coletado:
        # contagens reais do corpus + evidência (termo casado), detecção
        # e mitigação por padrão. Não é telemetria global nem previsão.
        return service.attack_patterns_report(conn)

    @app.get("/api/globe", tags=["inteligência"])
    def globe():
        # Ataques reais observados (SANS ISC/DShield), cache de 5 min.
        try:
            return service.globe()
        except Exception as e:
            return JSONResponse({"error": "globe source unavailable",
                                 "detail": str(e)[:200]}, status_code=502)

    @app.post("/api/collect", tags=["coleta"])
    def collect(conn=Depends(get_conn),
                actor=Depends(require_role("operator"))):
        if isinstance(actor, JSONResponse):
            return actor
        # Endpoint síncrono: o FastAPI roda em threadpool, sem bloquear o
        # event loop durante a coleta de rede dos conectores.
        result = service.collect(conn)
        errors = sum(1 for v in result.values() if v.get("error"))
        governance.record_audit(
            conn, actor, "collect",
            f"fontes={len(result)} erros={errors}",
            outcome="ok" if not errors else "partial")
        return result

    @app.get("/api/governance", tags=["governança"])
    def governance_report(conn=Depends(get_conn),
                          actor=Depends(require_role("admin"))):
        # Security, Compliance & Data Governance: números reais do banco e
        # da configuração; sem indicador fictício nem selo de conformidade.
        if isinstance(actor, JSONResponse):
            return actor
        return governance.report(conn)

    @app.post("/api/governance/retention/purge", tags=["governança"])
    def retention_purge(dry_run: bool = Query(default=True),
                        conn=Depends(get_conn),
                        actor=Depends(require_role("admin"))):
        if isinstance(actor, JSONResponse):
            return actor
        result = governance.retention_purge(conn, dry_run=dry_run)
        if not dry_run:
            governance.record_audit(conn, actor, "retention_purge",
                                    str(result["deleted"]))
        return result


    # --- DEXX Shield (módulo anti-bomber, somente defesa) -----------------
    # Corpo bruto (sem multipart): o arquivo nunca é extraído nem gravado;
    # análise em memória com teto de tamanho. Nome é só rótulo (basename).
    SHIELD_MAX_ARQUIVO = 25 * 1024 * 1024
    SHIELD_MAX_LOG = 5 * 1024 * 1024

    async def _shield_body(request, limite):
        dados = await request.body()
        if len(dados) > limite:
            return None, JSONResponse(
                {"error": f"arquivo grande demais (máx. {limite // (1024 * 1024)} MB)"},
                status_code=413)
        if not dados:
            return None, JSONResponse({"error": "corpo vazio"}, status_code=400)
        return dados, None

    @app.post("/api/shield/archive", tags=["shield"])
    async def shield_archive(request: Request, conn=Depends(get_conn),
                             actor=Depends(require_role("operator"))):
        if isinstance(actor, JSONResponse):
            return actor
        dados, erro = await _shield_body(request, SHIELD_MAX_ARQUIVO)
        if erro:
            return erro
        nome = request.headers.get("x-filename", "arquivo")
        try:
            rel = shield.analisar_arquivo_bytes(dados, nome)
        except (ValueError, OSError) as e:
            return JSONResponse({"error": str(e)[:300]}, status_code=400)
        governance.record_audit(conn, actor, "shield_archive",
                                f"bytes={len(dados)} score={rel.score}")
        return rel.to_dict()

    @app.post("/api/shield/logs", tags=["shield"])
    async def shield_logs(request: Request, conn=Depends(get_conn),
                          actor=Depends(require_role("operator"))):
        if isinstance(actor, JSONResponse):
            return actor
        dados, erro = await _shield_body(request, SHIELD_MAX_LOG)
        if erro:
            return erro
        nome = request.headers.get("x-filename", "log.csv")
        try:
            rel = shield.analisar_logs_texto(
                dados.decode("utf-8-sig", errors="strict"), nome)
        except (ValueError, UnicodeDecodeError) as e:
            return JSONResponse({"error": str(e)[:300]}, status_code=400)
        governance.record_audit(conn, actor, "shield_logs",
                                f"bytes={len(dados)} score={rel.score}")
        return rel.to_dict()

    return app


app = create_app()


def serve(port=8000):
    print(f"GlobalSOC em http://localhost:{port}")
    uvicorn.run(app, host="0.0.0.0", port=port)


if __name__ == "__main__":
    serve(int(os.environ.get("PORT", "8000")))
