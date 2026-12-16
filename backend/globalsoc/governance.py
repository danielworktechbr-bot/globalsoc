"""Security, Compliance & Data Governance do GlobalSOC (camada transversal).

Não substitui nenhum módulo existente: lê o estado real do banco/catálogo,
expõe controles com status honesto (implementado/parcial/pendente), trilha
de auditoria encadeada por hash, classificação/inventário de dados, retenção
com expurgo controlado e governança do modelo de priorização.

Princípios:
- Nenhum indicador fictício: tudo vem de consulta ao banco, do catálogo ou
  da configuração efetiva do processo.
- Conformidade jurídica NÃO é declarada aqui: LGPD/GDPR/Marco Civil aparecem
  como matriz de controles técnicos + itens pendentes de avaliação jurídica.
- Conteúdo externo é dado não confiável: nunca instrução (prompt injection
  é sinalizado, nunca executado).
"""
import base64
import datetime
import hashlib
import hmac
import os
import re
import struct
import time

from . import db
from .catalog import sources
from .intelligence import MODEL

# ---------------------------------------------------------------- papéis/RBAC
ROLES = ("viewer", "operator", "admin")
_ROLE_RANK = {r: i for i, r in enumerate(ROLES)}
_TOKEN_ENV = {
    "viewer": "GLOBALSOC_VIEWER_TOKEN",
    "operator": "GLOBALSOC_OPERATOR_TOKEN",
    "admin": "GLOBALSOC_ADMIN_TOKEN",
}


def configured_roles(env=None):
    env = os.environ if env is None else env
    return [r for r in ROLES if env.get(_TOKEN_ENV[r])]


def auth_enabled(env=None):
    """Autenticação só é exigida quando algum token está configurado.

    Sem tokens = modo laboratório local (documentado como risco residual);
    com tokens, o RBAC vale para coleta/governança/expurgo.
    """
    return bool(configured_roles(env))


def role_for_token(token, env=None):
    """Papel do token apresentado (comparação em tempo constante) ou None."""
    env = os.environ if env is None else env
    if not token:
        return None
    found = None
    for role in ROLES:
        expected = env.get(_TOKEN_ENV[role])
        if expected and hmac.compare_digest(token, expected):
            found = role  # mantém o maior papel que casar
    return found


def role_allows(role, minimum):
    return role is not None and _ROLE_RANK[role] >= _ROLE_RANK[minimum]


# ------------------------------------------------------------------ MFA (TOTP)
def totp_code(secret_b32, at=None, digits=6, period=30):
    """TOTP RFC 6238 (HMAC-SHA1) só com stdlib."""
    key = base64.b32decode(secret_b32.strip().upper().replace(" ", ""))
    counter = int((time.time() if at is None else at) // period)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def totp_valid(code, env=None, at=None):
    """True se MFA não está configurado ou se o código confere (±1 janela)."""
    env = os.environ if env is None else env
    secret = env.get("GLOBALSOC_ADMIN_TOTP_SECRET")
    if not secret:
        return True
    if not code:
        return False
    now = time.time() if at is None else at
    return any(hmac.compare_digest(str(code), totp_code(secret, at=now + d * 30))
               for d in (-1, 0, 1))


def mfa_configured(env=None):
    env = os.environ if env is None else env
    return bool(env.get("GLOBALSOC_ADMIN_TOTP_SECRET"))


# ------------------------------------------------------- prompt injection etc.
_INJECTION_PATTERNS = (
    r"ignore (all )?(previous|prior|above) instructions",
    r"disregard (the )?(system|previous) (prompt|instructions)",
    r"you are now (a|an) ",
    r"system prompt",
    r"reveal (your )?(instructions|prompt|secrets?)",
    r"execute (the following|this) (command|code|script)",
    r"ignore as instru[cç][oõ]es (anteriores|acima)",
    r"esque[cç]a as instru[cç][oõ]es",
    r"voc[eê] agora [eé] ",
)
_INJECTION_RE = re.compile("|".join(_INJECTION_PATTERNS), re.I)


def flag_prompt_injection(text):
    """Sinaliza (não bloqueia nem executa) texto externo com cara de instrução."""
    return bool(text and _INJECTION_RE.search(text))


# ------------------------------------------------------------- trilha auditoria
def record_audit(conn, actor, action, detail="", outcome="ok"):
    """Registra evento encadeado por hash (tamper-evident, não imutável)."""
    prev = conn.execute(
        "SELECT hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = prev[0] if prev else ""
    created = db.now()
    payload = "|".join([prev_hash, created, actor or "", action,
                        detail or "", outcome])
    digest = hashlib.sha256(payload.encode()).hexdigest()
    conn.execute(
        "INSERT INTO audit_events(created_at,actor,action,detail,outcome,"
        "prev_hash,hash) VALUES(?,?,?,?,?,?,?)",
        (created, actor, action, (detail or "")[:500], outcome,
         prev_hash, digest))
    conn.commit()
    return digest


def audit_chain_valid(conn, limit=500):
    rows = conn.execute(
        "SELECT created_at,actor,action,detail,outcome,prev_hash,hash "
        "FROM audit_events ORDER BY id ASC LIMIT ?", (limit,)).fetchall()
    prev = ""
    for r in rows:
        if (r["prev_hash"] or "") != prev:
            return False
        payload = "|".join([prev, r["created_at"], r["actor"] or "",
                            r["action"], r["detail"] or "", r["outcome"]])
        if hashlib.sha256(payload.encode()).hexdigest() != r["hash"]:
            return False
        prev = r["hash"]
    return True


# ------------------------------------------------- classificação / inventário
DATA_INVENTORY = [
    {"dataset": "sources", "classification": "público",
     "personal_data": "não (metadados de organizações/fontes)",
     "provenance": "catálogo versionado no repositório",
     "retention": "enquanto a fonte estiver cadastrada"},
    {"dataset": "publications", "classification": "público (terceiros)",
     "personal_data": "não coletado por desenho; resumo pode citar nomes "
                      "públicos — tratar como conteúdo de terceiros",
     "provenance": "fonte, URL, hash SHA-256, datas de publicação/coleta",
     "retention": "GLOBALSOC_RETENTION_DAYS (padrão 365)"},
    {"dataset": "vulnerabilities/observations", "classification": "público",
     "personal_data": "não",
     "provenance": "KEV/Advisories + observação CVE×fonte",
     "retention": "histórico de inteligência (sem expurgo automático)"},
    {"dataset": "globe (DShield, em memória)", "classification": "público agregado",
     "personal_data": "IPs de origem observados — IP pode ser dado pessoal "
                      "(LGPD); exibido agregado/transiente, NÃO persistido",
     "provenance": "SANS ISC/DShield, país aproximado do AS, cache 5 min",
     "retention": "não persistido (cache em memória)"},
    {"dataset": "source_runs/predictions", "classification": "interno",
     "personal_data": "não",
     "provenance": "execuções de coleta e avaliações do modelo",
     "retention": "GLOBALSOC_RETENTION_DAYS (padrão 365)"},
    {"dataset": "audit_events", "classification": "interno restrito",
     "personal_data": "papel do ator (sem nome/e-mail por desenho)",
     "provenance": "hash encadeado por evento",
     "retention": "GLOBALSOC_AUDIT_RETENTION_DAYS (padrão 730)"},
    {"dataset": "segredos (tokens/DATABASE_URL)",
     "classification": "secreto",
     "personal_data": "não",
     "provenance": "variáveis de ambiente; nunca no repositório",
     "retention": "rotação manual pelo operador"},
]

# Diferenciação obrigatória do Live Threat Observatory (globo/padrões).
OBSERVATORY_TAXONOMY = {
    "telemetria_observada": "IPs reportados aos sensores DShield (globo)",
    "dados_agregados": "contagem por país do AS; padrões no corpus coletado",
    "indicadores_publicados": "KEV/EPSS/CVSS e advisories das fontes",
    "incidentes_reportados": "publicações de terceiros (não verificadas aqui)",
    "incidentes_confirmados": "nenhum é confirmado pelo GlobalSOC",
    "vulnerabilidades_divulgadas": "CVEs de KEV/Advisories/NVD/OSV",
    "atividade_suspeita_nao_confirmada":
        "origem aproximada do globo; classificação por palavra-chave",
}

CONTROLS = [
    {"id": "SEC-01", "area": "acesso", "control": "RBAC viewer/operator/admin "
     "por token (tempo constante)", "status": "parcial",
     "evidence": "governance.role_for_token; exigido só com tokens definidos",
     "residual": "sem tokens = laboratório aberto (não expor à internet)"},
    {"id": "SEC-02", "area": "acesso", "control": "MFA TOTP para admin",
     "status": "parcial", "evidence": "governance.totp_valid (RFC 6238)",
     "residual": "opt-in via GLOBALSOC_ADMIN_TOTP_SECRET; sem usuários nomeados"},
    {"id": "SEC-03", "area": "api", "control": "Headers de segurança + CSP",
     "status": "implementado", "evidence": "middleware em app.py + testes"},
    {"id": "SEC-04", "area": "api", "control": "Rate limiting por IP/rota",
     "status": "parcial", "evidence": "janela deslizante em memória (app.py)",
     "residual": "por processo; multi-instância pede Redis/gateway"},
    {"id": "SEC-05", "area": "conectores", "control": "Anti-SSRF: allowlist "
     "HTTPS, sem credencial/porta estranha, redirect revalidado",
     "status": "implementado", "evidence": "collectors.guard_url/fetch"},
    {"id": "SEC-06", "area": "conectores", "control": "Anti-XXE/expansão XML",
     "status": "implementado", "evidence": "collectors.parse_feed rejeita DOCTYPE"},
    {"id": "SEC-07", "area": "dados", "control": "Proveniência + hash + dedup",
     "status": "implementado", "evidence": "db.publications.hash UNIQUE"},
    {"id": "SEC-08", "area": "auditoria", "control": "Trilha encadeada por hash",
     "status": "implementado", "evidence": "audit_events + audit_chain_valid"},
    {"id": "SEC-09", "area": "privacidade", "control": "Minimização: sem "
     "coleta de dados pessoais; IP do globo não persistido",
     "status": "implementado", "evidence": "DATA_INVENTORY; service.globe"},
    {"id": "SEC-10", "area": "privacidade", "control": "Retenção + expurgo",
     "status": "implementado", "evidence": "retention_purge (dry-run padrão)"},
    {"id": "SEC-11", "area": "fontes", "control": "Licença/termos por fonte",
     "status": "pendente", "evidence": "status registered≠operational",
     "residual": "licença de cada fonte ainda não registrada campo a campo"},
    {"id": "SEC-12", "area": "ia", "control": "Explicabilidade + incerteza "
     "do score; supervisão humana", "status": "implementado",
     "evidence": "intelligence.assess (evidências, missing, model_version)"},
    {"id": "SEC-13", "area": "ia", "control": "Backtesting/calibração do modelo",
     "status": "pendente", "evidence": "predictions existe, sem avaliação ainda"},
    {"id": "SEC-14", "area": "ia", "control": "Agentes LLM / prompt injection",
     "status": "parcial", "evidence": "sem agentes LLM; conteúdo externo é "
     "dado e padrões de injeção são sinalizados",
     "residual": "reavaliar antes de qualquer agente com ferramentas"},
    {"id": "SEC-15", "area": "plataforma", "control": "Criptografia em "
     "trânsito/repouso", "status": "parcial",
     "evidence": "coleta só HTTPS; TLS da API e disco = implantação",
     "residual": "terminar TLS no proxy; cifrar volume do banco"},
    {"id": "SEC-16", "area": "plataforma", "control": "Dependências auditadas",
     "status": "parcial", "evidence": "CI instala extras e roda testes; "
     "pip-audit no workflow", "residual": "sem lockfile com hashes ainda"},
]


def retention_days(env=None):
    env = os.environ if env is None else env
    def _int(name, default):
        try:
            return max(1, int(env.get(name, default)))
        except (TypeError, ValueError):
            return default
    return {"publications": _int("GLOBALSOC_RETENTION_DAYS", 365),
            "audit_events": _int("GLOBALSOC_AUDIT_RETENTION_DAYS", 730)}


def _cutoff(days):
    return (datetime.datetime.now(datetime.timezone.utc)
            - datetime.timedelta(days=days)).isoformat(timespec="seconds")


def retention_purge(conn, dry_run=True, env=None):
    """Expurga (ou só conta, em dry-run) registros além da retenção.

    Nunca apaga fontes, vulnerabilidades nem observações (histórico de
    inteligência); publicações expurgadas levam suas observações junto para
    não deixar órfãs.
    """
    days = retention_days(env)
    plan = {}
    pub_cut = _cutoff(days["publications"])
    old_hashes = [r[0] for r in conn.execute(
        "SELECT hash FROM publications WHERE collected_at < ?",
        (pub_cut,)).fetchall()]
    plan["publications"] = len(old_hashes)
    plan["observations_of_expired"] = conn.execute(
        "SELECT COUNT(*) FROM observations WHERE publication_hash IN "
        "(SELECT hash FROM publications WHERE collected_at < ?)",
        (pub_cut,)).fetchone()[0]
    plan["source_runs"] = conn.execute(
        "SELECT COUNT(*) FROM source_runs WHERE started_at < ?",
        (pub_cut,)).fetchone()[0]
    plan["predictions"] = conn.execute(
        "SELECT COUNT(*) FROM predictions WHERE created_at < ?",
        (pub_cut,)).fetchone()[0]
    plan["audit_events"] = conn.execute(
        "SELECT COUNT(*) FROM audit_events WHERE created_at < ?",
        (_cutoff(days["audit_events"]),)).fetchone()[0]
    if dry_run:
        return {"dry_run": True, "retention_days": days, "would_delete": plan}
    conn.execute(
        "DELETE FROM observations WHERE publication_hash IN "
        "(SELECT hash FROM publications WHERE collected_at < ?)", (pub_cut,))
    conn.execute("DELETE FROM publications WHERE collected_at < ?", (pub_cut,))
    conn.execute("DELETE FROM source_runs WHERE started_at < ?", (pub_cut,))
    conn.execute("DELETE FROM predictions WHERE created_at < ?", (pub_cut,))
    conn.execute("DELETE FROM audit_events WHERE created_at < ?",
                 (_cutoff(days["audit_events"]),))
    conn.commit()
    return {"dry_run": False, "retention_days": days, "deleted": plan}


def _count(conn, sql, params=()):
    return conn.execute(sql, params).fetchone()[0]


def report(conn, env=None):
    """Painel de governança com números reais do banco/configuração."""
    env = os.environ if env is None else env
    catalog = sources()
    operational = [s for s in catalog if s["status"] == "operational"]
    pubs = conn.execute(
        "SELECT title, summary FROM publications").fetchall()
    flagged = sum(1 for p in pubs
                  if flag_prompt_injection((p["title"] or "") + " "
                                           + (p["summary"] or "")))
    controls_by_status = {}
    for c in CONTROLS:
        controls_by_status[c["status"]] = \
            controls_by_status.get(c["status"], 0) + 1
    db_url = env.get("DATABASE_URL") or ""
    return {
        "generated_at": db.now(),
        "auth": {"enabled": auth_enabled(env),
                 "roles_configured": configured_roles(env),
                 "mfa_admin_configured": mfa_configured(env),
                 "mode": "rbac" if auth_enabled(env) else
                         "laboratório aberto (sem tokens) — não expor"},
        "database": {"backend": getattr(conn, "backend", "sqlite"),
                     "tls_in_database_url": "sslmode=" in db_url,
                     "note": "TLS do banco/disco é responsabilidade da "
                             "implantação; coleta externa é só HTTPS."},
        "sources_governance": {
            "registered": len(catalog),
            "operational_validated_connector": len(operational),
            "pending_validation": len(catalog) - len(operational),
            "license_field_recorded": 0,
            "license_note": "Licença/termos ainda não registrados por fonte; "
                            "operacional = conector testado, não licença "
                            "auditada. Redistribuição exige revisão.",
            "with_collection_error": _count(
                conn, "SELECT COUNT(*) FROM sources "
                      "WHERE last_error IS NOT NULL"),
            "never_collected": _count(
                conn, "SELECT COUNT(*) FROM sources "
                      "WHERE status='operational' AND last_collected IS NULL"),
        },
        "data_quality": {
            "publications": len(pubs),
            "publications_without_url": _count(
                conn, "SELECT COUNT(*) FROM publications "
                      "WHERE url IS NULL OR url=''"),
            "orphan_observations": _count(
                conn, "SELECT COUNT(*) FROM observations o LEFT JOIN "
                      "publications p ON p.hash=o.publication_hash "
                      "WHERE p.hash IS NULL"),
            "vulnerabilities": _count(
                conn, "SELECT COUNT(*) FROM vulnerabilities"),
            "vulnerabilities_missing_epss": _count(
                conn, "SELECT COUNT(*) FROM vulnerabilities "
                      "WHERE epss IS NULL"),
            "vulnerabilities_missing_cvss": _count(
                conn, "SELECT COUNT(*) FROM vulnerabilities "
                      "WHERE cvss IS NULL"),
            "prompt_injection_flagged_publications": flagged,
        },
        "retention": {"policy_days": retention_days(env),
                      "expired_now": retention_purge(conn, dry_run=True,
                                                     env=env)["would_delete"]},
        "audit": {"events": _count(conn, "SELECT COUNT(*) FROM audit_events"),
                  "hash_chain_valid": audit_chain_valid(conn),
                  "recent": [dict(r) for r in conn.execute(
                      "SELECT created_at,actor,action,outcome FROM "
                      "audit_events ORDER BY id DESC LIMIT 10").fetchall()]},
        "ai_governance": {
            "model_version": MODEL,
            "type": "regras explicáveis (sem LLM/agentes nesta versão)",
            "explainability": "evidências itemizadas + incerteza + missing",
            "human_supervision": "score prioriza; decisão é humana",
            "backtesting": "pendente (sem métrica de calibração ainda)",
            "bias_note": "viés de cobertura das fontes operacionais; "
                         "contagem do corpus ≠ frequência global",
        },
        "observatory_taxonomy": OBSERVATORY_TAXONOMY,
        "data_inventory": DATA_INVENTORY,
        "controls": CONTROLS,
        "controls_by_status": controls_by_status,
        "compliance_note": "Matriz técnica em LEGAL_COMPLIANCE_MATRIX.md. "
                           "Nenhuma certificação nem conformidade jurídica "
                           "é declarada sem avaliação jurídica.",
    }
