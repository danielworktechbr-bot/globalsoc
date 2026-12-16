import argparse, json, os, sys
from . import db, service, shield
from .app import serve


def _shield(a):
    """DEXX Shield: defesa anti-bomber. Retorna 2 se score >= 70."""
    try:
        rel = (shield.analisar_arquivo(a.caminho) if a.tipo == "arquivo"
               else shield.analisar_logs(a.caminho))
    except (ValueError, OSError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps(rel.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"\nDEXX Shield (GlobalSOC) — análise de {rel.tipo}")
        print(f"Alvo: {rel.alvo}")
        print(f"Score de risco: {rel.score}/100  |  Veredito: {rel.veredito}\n")
        print("Métricas:")
        for chave, valor in rel.metricas.items():
            print(f"  - {chave}: {valor}")
        print("\nAchados:")
        for ach in rel.achados:
            print(f"  [{ach.severidade.upper()}] {ach.titulo} (+{ach.pontos})")
            print(f"      {ach.detalhe}")
            print(f"      → {ach.recomendacao}")
        print("\nFerramenta defensiva: nada foi extraído, enviado ou disparado.")
    return 2 if rel.score >= 70 else 0


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="globalsoc",
        description="GlobalSOC — PostgreSQL via DATABASE_URL; sem ele, "
                    "SQLite (GLOBALSOC_DB).")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("collect")
    sub.add_parser("stats")
    s = sub.add_parser("serve"); s.add_argument("--port", type=int, default=8000)
    m = sub.add_parser(
        "migrate",
        help="copia os dados do SQLite para o PostgreSQL (DATABASE_URL)")
    m.add_argument("--from-sqlite", default=os.environ.get(
        "GLOBALSOC_DB", "globalsoc.db"))
    sh = sub.add_parser(
        "shield",
        help="DEXX Shield: detecta zip bomb (sem extrair) e padrão "
             "SMS/call bomber em logs próprios. Somente defesa.")
    sh_sub = sh.add_subparsers(dest="tipo", required=True)
    for tipo, ajuda in (("arquivo", "analisa ZIP/TAR sem extrair"),
                        ("logs", "analisa log CSV/JSON de SMS/ligações")):
        sp = sh_sub.add_parser(tipo, help=ajuda)
        sp.add_argument("caminho")
        sp.add_argument("--json", action="store_true", help="saída em JSON")
    a = p.parse_args(argv)
    if a.cmd == "shield":
        return _shield(a)
    if a.cmd == "migrate":
        url = os.environ.get("DATABASE_URL")
        if not url:
            sys.exit("Defina DATABASE_URL (postgresql://...) para migrar; "
                     "sem ele o GlobalSOC continua no SQLite.")
        print(json.dumps(
            db.migrate_sqlite_to_postgres(a.from_sqlite, url),
            indent=2, ensure_ascii=False))
        return 0
    c = db.connect()
    try:
        if a.cmd == "collect":
            print(json.dumps(service.collect(c), indent=2, ensure_ascii=False))
        elif a.cmd == "stats":
            from .catalog import sources; db.upsert_sources(c, sources())
            print(json.dumps({"database": c.backend, **service.overview(c)},
                             indent=2, ensure_ascii=False))
        else:
            serve(a.port)
    finally:
        if a.cmd != "serve":
            c.close()
    return 0


if __name__ == "__main__": sys.exit(main())
