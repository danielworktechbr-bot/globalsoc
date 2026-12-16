"""Correlação + priorização preditiva explicável.
Score NÃO é previsão científica: é priorização com evidências e incerteza."""
MODEL = "prioritization-v0.1"
def assess(v, mention_sources=0):
    ev, score = [], 0.0
    if v.get("kev"):
        score += 40; ev.append("CISA KEV: exploração conhecida (+40)")
    if v.get("epss") is not None:
        pts = round(float(v["epss"]) * 30, 1); score += pts
        ev.append(f"EPSS {float(v['epss']):.1%} probabilidade 30d (+{pts})")
    if v.get("cvss") is not None:
        pts = round(float(v["cvss"]) * 2, 1); score += pts
        ev.append(f"CVSS {v['cvss']} (+{pts})")
    if mention_sources:
        pts = min(mention_sources * 3, 10); score += pts
        ev.append(f"mencionada por {mention_sources} fonte(s) independente(s) (+{pts})")
    if str(v.get("ransomware") or "").lower() == "known":
        score += 5; ev.append("uso conhecido em ransomware (+5)")
    score = min(round(score, 1), 100.0)
    band = "P0" if score >= 70 else "P1" if score >= 50 else "P2" if score >= 30 else "P3"
    missing = [k for k in ("epss", "cvss") if v.get(k) is None]
    unc = "alta" if len(missing) == 2 else "média" if missing else "baixa"
    return {"cve": v.get("cve"), "score": score, "band": band, "evidence": ev,
            "uncertainty": unc, "missing": missing, "model_version": MODEL,
            "horizon": "30 dias (EPSS)", "note": "Priorização explicável, não certeza de exploração."}
