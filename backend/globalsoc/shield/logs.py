"""Detecção defensiva de padrão SMS/call bomber em logs que VOCÊ já tem.

A ferramenta não envia SMS, não faz ligação e não gera tráfego. Ela lê um
log exportado (CSV ou JSON) do seu sistema/operadora/gateway e procura a
assinatura de um ataque de flood contra um destino:

- rajada: muitos eventos para o mesmo destino em janela curta (60s/10min);
- muitos remetentes diferentes atingindo o mesmo destino (botnet/serviços);
- mesmo conteúdo repetido em massa (hash de conteúdo idêntico);
- SMS + ligação ao mesmo tempo contra o mesmo destino.

Destino e remetente são mascarados no relatório (privacidade).
Use apenas em logs próprios ou com autorização (LGPD).
"""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding, Report, finalizar, mascarar

ALIASES = {
    "timestamp": ("timestamp", "data", "data_hora", "hora", "time", "ts", "criado_em"),
    "destino": ("destino", "destination", "numero", "telefone", "to", "destinatario"),
    "remetente": ("remetente", "sender", "origem", "from", "de"),
    "canal": ("canal", "channel", "tipo", "type"),
    "hash_conteudo": ("hash_conteudo", "content_hash", "hash", "conteudo_hash"),
}


def _campo(registro: dict, nome: str) -> str:
    for alias in ALIASES[nome]:
        for chave, valor in registro.items():
            if chave.strip().lower() == alias and valor not in (None, ""):
                return str(valor).strip()
    return ""


def _parse_ts(valor: str) -> float | None:
    v = valor.strip()
    try:
        return float(v)  # epoch em segundos
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(v, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


MAX_REGISTROS = 200_000


def _ler_registros_texto(texto: str, nome: str = "") -> list[dict]:
    if nome.lower().endswith(".json") or texto.lstrip().startswith(("[", "{")):
        dados = json.loads(texto)
        if isinstance(dados, dict):
            dados = dados.get("eventos") or dados.get("logs") or []
        registros = [d for d in dados if isinstance(d, dict)]
    else:
        registros = list(csv.DictReader(texto.splitlines()))
    if len(registros) > MAX_REGISTROS:
        raise ValueError(f"Log grande demais para analisar com segurança "
                         f"({len(registros):,} > {MAX_REGISTROS:,} registros); "
                         "divida o arquivo por período.")
    return registros


def _max_na_janela(tempos: list[float], janela: float) -> int:
    """Maior número de eventos dentro de qualquer janela deslizante."""
    tempos = sorted(tempos)
    melhor = esquerda = 0
    for direita, t in enumerate(tempos):
        while t - tempos[esquerda] > janela:
            esquerda += 1
        melhor = max(melhor, direita - esquerda + 1)
    return melhor


def analisar_logs_texto(texto: str, nome: str = "log") -> Report:
    """Analisa log CSV/JSON em memória (API). Destino mascarado no relatório."""
    alvo = Path(nome or "log").name[:120] or "log"
    registros = _ler_registros_texto(texto, alvo)

    eventos: list[dict] = []
    ignorados = 0
    for r in registros:
        ts = _parse_ts(_campo(r, "timestamp"))
        destino = _campo(r, "destino")
        if ts is None or not destino:
            ignorados += 1
            continue
        eventos.append({
            "ts": ts, "destino": destino,
            "remetente": _campo(r, "remetente"),
            "canal": _campo(r, "canal").lower(),
            "hash": _campo(r, "hash_conteudo"),
        })
    if not eventos:
        raise ValueError("Nenhum evento válido: o log precisa de timestamp e destino "
                         "(colunas aceitas: timestamp/data_hora, destino/numero/telefone).")

    por_destino: dict[str, list[dict]] = defaultdict(list)
    for e in eventos:
        por_destino[e["destino"]].append(e)

    pior_destino, pior_60, pior_600 = "", 0, 0
    for destino, evs in por_destino.items():
        tempos = [e["ts"] for e in evs]
        m60, m600 = _max_na_janela(tempos, 60), _max_na_janela(tempos, 600)
        if m60 > pior_60 or (m60 == pior_60 and m600 > pior_600):
            pior_destino, pior_60, pior_600 = destino, m60, m600

    evs_pior = por_destino[pior_destino]
    remetentes = {e["remetente"] for e in evs_pior if e["remetente"]}
    canais = {e["canal"] for e in evs_pior if e["canal"]}
    hashes = Counter(e["hash"] for e in eventos if e["hash"])
    hash_mais_repetido = hashes.most_common(1)[0][1] if hashes else 0

    achados: list[Finding] = []
    if pior_60 >= 50:
        achados.append(Finding("RAJADA_CRITICA", "Rajada crítica contra um destino", "critica", 40,
            f"{pior_60} eventos em 60 segundos para o destino {mascarar(pior_destino)}. "
            "Uso humano normal não gera esse volume: é assinatura de flood/bomber.",
            "Bloqueie/limite na origem (rate limit por destino), preserve o log como evidência "
            "e avise a operadora/gateway."))
    elif pior_60 >= 20:
        achados.append(Finding("RAJADA_ALTA", "Rajada alta contra um destino", "alta", 30,
            f"{pior_60} eventos em 60 segundos para o destino {mascarar(pior_destino)}.",
            "Aplique rate limit por destino e investigue a origem dos envios."))
    elif pior_60 >= 10:
        achados.append(Finding("RAJADA_MEDIA", "Rajada suspeita contra um destino", "media", 20,
            f"{pior_60} eventos em 60 segundos para o destino {mascarar(pior_destino)}.",
            "Monitore o destino e considere limite de envios por minuto."))
    elif pior_60 >= 5:
        achados.append(Finding("RAJADA_BAIXA", "Volume acima do comum em 1 minuto", "baixa", 10,
            f"{pior_60} eventos em 60 segundos para o destino {mascarar(pior_destino)}.",
            "Pode ser campanha legítima; confirme com quem disparou."))

    if pior_600 >= 200:
        achados.append(Finding("SUSTENTADO", "Flood sustentado em 10 minutos", "alta", 25,
            f"{pior_600} eventos em 10 minutos para o destino {mascarar(pior_destino)}.",
            "Trate como incidente: limite, evidência e contato com a operadora."))
    elif pior_600 >= 60:
        achados.append(Finding("SUSTENTADO_MEDIO", "Volume sustentado em 10 minutos", "media", 15,
            f"{pior_600} eventos em 10 minutos para o destino {mascarar(pior_destino)}.",
            "Investigue a origem e aplique limite por janela maior também."))

    if len(remetentes) >= 20:
        achados.append(Finding("MUITOS_REMETENTES", "Muitos remetentes contra o mesmo destino", "alta", 20,
            f"{len(remetentes)} remetentes diferentes atingindo {mascarar(pior_destino)}. "
            "Padrão típico de serviços de bomber que distribuem o envio.",
            "Bloqueio por remetente não basta: limite por destino é a defesa principal."))
    elif len(remetentes) >= 5:
        achados.append(Finding("REMETENTES_VARIADOS", "Remetentes variados contra o mesmo destino", "media", 10,
            f"{len(remetentes)} remetentes diferentes atingindo {mascarar(pior_destino)}.",
            "Confira se são origens legítimas do seu sistema."))

    if hash_mais_repetido >= 20:
        achados.append(Finding("CONTEUDO_REPETIDO", "Mesmo conteúdo repetido em massa", "media", 15,
            f"O mesmo hash de conteúdo aparece {hash_mais_repetido} vezes no log.",
            "Conteúdo idêntico em massa reforça a hipótese de disparo automatizado."))
    if len(canais) >= 2 and pior_60 >= 10:
        achados.append(Finding("MULTI_CANAL", "SMS e ligação ao mesmo tempo", "media", 10,
            f"Canais {sorted(canais)} atingindo {mascarar(pior_destino)} em rajada — "
            "combinação comum em call/SMS bomber.",
            "Limite todos os canais por destino, não só um."))

    if not achados:
        achados.append(Finding("SEM_PADRAO", "Sem padrão de bomber no log", "info", 0,
            "Nenhuma rajada, concentração de remetentes ou repetição em massa acima dos limiares.",
            "Mantenha rate limit por destino como prevenção."))

    metricas = {
        "eventos_analisados": len(eventos),
        "registros_ignorados": ignorados,
        "destinos_distintos": len(por_destino),
        "pior_destino_mascarado": mascarar(pior_destino),
        "max_eventos_60s_mesmo_destino": pior_60,
        "max_eventos_10min_mesmo_destino": pior_600,
        "remetentes_distintos_pior_destino": len(remetentes),
        "canais_pior_destino": sorted(canais),
        "hash_conteudo_mais_repetido": hash_mais_repetido,
    }
    return finalizar(alvo, "logs", achados, metricas)


def analisar_logs(caminho: str | Path) -> Report:
    p = Path(caminho)
    if not p.is_file():
        raise ValueError(f"Arquivo não encontrado: {p}")
    return analisar_logs_texto(p.read_text(encoding="utf-8-sig"), str(p))
