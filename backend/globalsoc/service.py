from . import attack_patterns, collectors, db
from .catalog import sources, operational
from .intelligence import assess
import json, time

FEEDS = {"cisa-advisories","cert-br","sans-isc","unit42","eset","kaspersky","ncsc-uk"}

def collect(c, only=None, enrich_top=5):
    db.upsert_sources(c, sources())
    report = {}
    for s in operational():
        if only and s["id"] not in only:
            continue
        started, items, error = db.now(), 0, None
        try:
            if s["id"] in FEEDS:
                items = db.insert_publications(c, collectors.parse_feed(collectors.fetch(s["url"]), s["id"]))
            elif s["id"] == "cisa-kev":
                items = db.upsert_vulnerabilities(c, collectors.parse_kev(collectors.fetch(s["url"])))
            elif s["id"] == "github-advisories":
                items = db.upsert_vulnerabilities(c, collectors.parse_github_advisories(
                    collectors.fetch(s["url"] + "?per_page=25")))
            else:
                continue  # enriquecedores EPSS/NVD/OSV rodam abaixo
        except Exception as e:
            error = str(e)[:300]
        c.execute("INSERT INTO source_runs(source_id,started_at,finished_at,items,error) VALUES(?,?,?,?,?)",
                  (s["id"], started, db.now(), items, error))
        c.execute("UPDATE sources SET last_collected=?,last_error=? WHERE id=?", (db.now(), error, s["id"]))
        c.commit(); report[s["id"]] = {"items": items, "error": error}
    # Enriquecimento real EPSS + NVD das KEV mais recentes sem EPSS
    rows = c.execute("SELECT cve FROM vulnerabilities WHERE kev=1 AND epss IS NULL ORDER BY date_added DESC LIMIT ?",
                     (enrich_top,)).fetchall()
    for r in rows:
        try:
            epss = collectors.enrich_epss(r["cve"]); nvd = collectors.enrich_nvd(r["cve"]) or {}
            c.execute("UPDATE vulnerabilities SET epss=?,cvss=?,updated_at=? WHERE cve=?",
                      (epss, nvd.get("cvss"), db.now(), r["cve"])); c.commit()
        except Exception:
            pass
    return report

def overview(c):
    q = lambda sql: c.execute(sql).fetchone()[0]
    return {"sources_registered": q("SELECT COUNT(*) FROM sources"),
            "sources_operational": q("SELECT COUNT(*) FROM sources WHERE status='operational'"),
            "publications": q("SELECT COUNT(*) FROM publications"),
            "vulnerabilities": q("SELECT COUNT(*) FROM vulnerabilities"),
            "kev": q("SELECT COUNT(*) FROM vulnerabilities WHERE kev=1"),
            "coverage_note": "Cobertura real = fontes operacionais acima. Não monitora toda a internet."}

def vulnerabilities(c, limit=50):
    rows = c.execute("""SELECT v.*, COUNT(DISTINCT o.source_id) AS mention_sources
        FROM vulnerabilities v LEFT JOIN observations o ON o.cve=v.cve
        GROUP BY v.cve ORDER BY v.kev DESC, v.epss DESC NULLS LAST LIMIT ?""", (limit,)).fetchall()
    out = []
    for r in rows:
        d = dict(r); d["assessment"] = assess(d, d["mention_sources"]); out.append(d)
    return sorted(out, key=lambda x: -x["assessment"]["score"])

# Centroides aproximados por país (ISO) só para posicionar o ponto no globo.
CENTROIDS = {"US":(39,-98),"BR":(-10,-52),"CA":(56,-106),"MX":(23,-102),"GB":(54,-2),
"DE":(51,10),"FR":(47,2),"NL":(52,5),"ES":(40,-4),"IT":(43,12),"PL":(52,19),"RU":(60,90),
"UA":(49,32),"TR":(39,35),"CN":(35,105),"JP":(36,138),"KR":(37,128),"IN":(21,78),
"SG":(1,104),"HK":(22,114),"AU":(-25,134),"NZ":(-42,172),"ZA":(-29,25),"NG":(10,8),
"EG":(27,30),"SA":(24,45),"AE":(24,54),"IL":(31,35),"IR":(32,53),"PK":(30,70),
"ID":(-3,120),"VN":(15,108),"TH":(15,101),"MY":(4,102),"PH":(13,122),"TW":(24,121),
"AR":(-35,-65),"CL":(-32,-71),"CO":(4,-73),"PE":(-9,-75),"SE":(62,15),"NO":(65,13),
"FI":(64,26),"DK":(56,10),"CH":(47,8),"AT":(48,14),"BE":(51,5),"CZ":(50,15),
"RO":(46,25),"BG":(43,25),"GR":(39,22),"PT":(40,-8),"IE":(53,-8),"IS":(65,-19),
"SC":(-5,56),"LT":(56,24),"LV":(57,25),"EE":(59,25),"HU":(47,20),"SK":(49,20),
"RS":(44,21),"HR":(45,16),"MD":(47,29),"BY":(54,28),"KZ":(48,67),"UZ":(41,64)}
_globe_cache = {"at": 0, "data": None}

def globe(limit=30, fetch=None, now=None):
    """Ataques reais observados (SANS ISC/DShield), agregados por país do AS.

    Sem destino inventado: os sensores reportam a origem; o alvo não é
    publicado por IP, então o globo mostra origem aproximada, não arcos.
    Cache de 5 min para respeitar a fonte.
    """
    fetch = fetch or collectors.fetch
    now = time.time() if now is None else now
    if _globe_cache["data"] and now - _globe_cache["at"] < 300:
        return _globe_cache["data"]
    rows = collectors.parse_isc_attack_sources(
        fetch(f"https://isc.sans.edu/api/sources/attacks/{int(limit)}?json"))
    points, by_country = [], {}
    for r in rows:
        try:
            info = collectors.parse_isc_ip(
                fetch(f"https://isc.sans.edu/api/ip/{r['ip']}?json"))
        except Exception:
            info = {"country": None, "asname": None, "network": None}
        cc = info["country"]
        latlon = CENTROIDS.get(cc or "")
        point = {**r, "country": cc, "asname": info["asname"],
                 "lat": latlon[0] if latlon else None,
                 "lon": latlon[1] if latlon else None}
        points.append(point)
        if cc:
            agg = by_country.setdefault(cc, {"country": cc, "ips": 0, "count": 0,
                                             "lat": point["lat"], "lon": point["lon"]})
            agg["ips"] += 1; agg["count"] += r.get("count") or 0
    data = {"source": "SANS Internet Storm Center / DShield",
            "source_url": "https://isc.sans.edu/api/sources/attacks/",
            "data_class": "telemetria_observada_agregada",
            "confirmation_status": "atividade_suspeita_nao_confirmada",
            "method": "sensores DShield; país aproximado pelo AS (ascountry)",
            "reliability": "média-alta para origem observada; não confirma "
                           "incidente, autor nem destino",
            "usage_restrictions": "uso defensivo; IP não persistido",
            "fetched_at": db.now(), "points": points,
            "by_country": sorted(by_country.values(), key=lambda x: -x["count"]),
            "note": ("Origem aproximada pelo país de registro do AS (ascountry). "
                     "Destino não publicado pela fonte — sem arcos inventados. "
                     "Atualiza a cada 5 min; não é todo o tráfego da internet.")}
    _globe_cache.update(at=now, data=data)
    return data


def attack_patterns_report(c):
    """Padrões de ataque no corpus coletado (regras explicáveis, ver
    attack_patterns.py). Contagem do corpus, não telemetria global."""
    return attack_patterns.analyze_db(c)
