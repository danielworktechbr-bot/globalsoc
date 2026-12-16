"""Conectores reais: RSS/Atom, CISA KEV, GitHub Advisories + enriquecedores
EPSS/NVD/OSV. Conteúdo externo é dado não confiável: nunca executado,
nunca interpretado como instrução. SSRF: só https e host na allowlist do catálogo."""
import hashlib, json, re, urllib.request, urllib.parse
import xml.etree.ElementTree as ET
from .catalog import sources

ALLOWED_HOSTS = {urllib.parse.urlparse(s["url"]).hostname for s in sources()}
MAX_BYTES = 8 * 1024 * 1024
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

def guard_url(url):
    p = urllib.parse.urlparse(url)
    # Anti-SSRF: só HTTPS, host do catálogo, sem credencial embutida e sem
    # porta não padrão (evita alcançar serviço interno via host permitido).
    if (p.scheme != "https" or p.hostname not in ALLOWED_HOSTS
            or p.username or p.password or p.port not in (None, 443)):
        raise ValueError(f"URL fora da allowlist: {url}")
    return url

class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
    """Revalida cada redirect: allowlist vale para o destino final também."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        guard_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

_OPENER = urllib.request.build_opener(_GuardedRedirect)

def fetch(url, timeout=20):
    guard_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": "GlobalSOC/0.1 (+defensive OSINT; public sources)"})
    with _OPENER.open(req, timeout=timeout) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("resposta da fonte excede o teto de tamanho")
    return data

def _text(el, *names):
    for n in names:
        for child in el:
            if child.tag.rsplit("}", 1)[-1] == n and child.text:
                return child.text.strip()
    return ""

def parse_feed(xml_bytes, source_id, limit=25):
    # Anti-XXE/expansão de entidades: feed legítimo não precisa de DOCTYPE.
    if b"<!DOCTYPE" in xml_bytes[:4096] or b"<!ENTITY" in xml_bytes[:4096]:
        raise ValueError("feed com DOCTYPE/ENTITY recusado (anti-XXE)")
    root = ET.fromstring(xml_bytes)
    items = [e for e in root.iter() if e.tag.rsplit("}", 1)[-1] in ("item", "entry")]
    out = []
    for it in items[:limit]:
        title, link = _text(it, "title"), _text(it, "link")
        if not link:
            for c in it:
                if c.tag.rsplit("}", 1)[-1] == "link" and c.get("href"):
                    link = c.get("href"); break
        summary = re.sub(r"<[^>]+>", " ", _text(it, "description", "summary"))[:600].strip()
        if title and link:
            out.append(_pub(source_id, title, link, summary, _text(it, "pubDate", "published", "updated")))
    return out

def _pub(source_id, title, url, summary, published):
    h = hashlib.sha256(f"{source_id}|{url}|{title}".encode()).hexdigest()
    return {"source_id": source_id, "title": title[:500], "url": url, "summary": summary,
            "published_at": published or None, "hash": h,
            "cves": sorted({c.upper() for c in CVE_RE.findall(title + " " + summary)})}

def parse_kev(data, limit=100):
    vulns = sorted(json.loads(data).get("vulnerabilities", []),
                   key=lambda v: v.get("dateAdded") or "")[-limit:]
    return [{"cve": v["cveID"], "vendor": v.get("vendorProject"), "product": v.get("product"),
             "name": v.get("vulnerabilityName"), "date_added": v.get("dateAdded"),
             "due_date": v.get("dueDate"), "ransomware": v.get("knownRansomwareCampaignUse"),
             "kev": True} for v in vulns if v.get("cveID")]

def parse_github_advisories(data, limit=25):
    out = []
    for a in json.loads(data)[:limit]:
        if a.get("cve_id"):
            out.append({"cve": a["cve_id"], "name": a.get("summary"), "severity": a.get("severity"),
                        "date_added": (a.get("published_at") or "")[:10], "kev": False})
    return out

def enrich_epss(cve):
    d = json.loads(fetch(f"https://api.first.org/data/v1/epss?cve={urllib.parse.quote(cve)}"))
    rows = d.get("data") or []
    return float(rows[0]["epss"]) if rows else None

def enrich_nvd(cve):
    d = json.loads(fetch(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={urllib.parse.quote(cve)}"))
    vulns = d.get("vulnerabilities") or []
    if not vulns:
        return None
    c = vulns[0]["cve"]
    cvss = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        m = (c.get("metrics") or {}).get(key)
        if m:
            cvss = m[0]["cvssData"]["baseScore"]; break
    desc = next((x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), "")
    return {"cvss": cvss, "description": desc[:600]}

def enrich_osv(cve):
    try:
        d = json.loads(fetch(f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(cve)}"))
        return {"osv_id": d.get("id"), "aliases": d.get("aliases", [])}
    except Exception:
        return None

# --- Globo de ataques: SANS ISC / DShield (dados reais observados) ---
# /api/sources/attacks/N lista IPs fonte com mais ataques reportados aos
# sensores DShield; /api/ip/<ip> traz ascountry (país de registro do AS,
# aproximação geográfica — não é localização exata do atacante).
def parse_isc_attack_sources(data):
    out = []
    for r in json.loads(data):
        if r.get("ip"):
            out.append({"ip": r["ip"], "attacks": r.get("attacks"),
                        "count": r.get("count"), "firstseen": r.get("firstseen"),
                        "lastseen": r.get("lastseen")})
    return out

def parse_isc_ip(data):
    ip = json.loads(data).get("ip") or {}
    return {"country": ip.get("ascountry"), "asname": ip.get("asname"),
            "network": ip.get("network")}
