"""Modelos de resultado do módulo DEXX Shield do GlobalSOC (somente defesa)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class Finding:
    codigo: str
    titulo: str
    severidade: str  # info | baixa | media | alta | critica
    pontos: int
    detalhe: str
    recomendacao: str


@dataclass
class Report:
    alvo: str
    tipo: str  # arquivo | logs
    score: int
    veredito: str
    achados: list[Finding] = field(default_factory=list)
    metricas: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def veredito(score: int) -> str:
    if score >= 85:
        return "CRITICO"
    if score >= 70:
        return "ALTO"
    if score >= 40:
        return "MODERADO"
    if score >= 15:
        return "BAIXO"
    return "MINIMO"


def finalizar(alvo: str, tipo: str, achados: list[Finding], metricas: dict) -> Report:
    score = max(0, min(100, sum(a.pontos for a in achados)))
    return Report(alvo=alvo, tipo=tipo, score=score, veredito=veredito(score),
                  achados=achados, metricas=metricas)


def mascarar(valor: str) -> str:
    """Mascara identificador (telefone etc.) para não expor dado pessoal no relatório."""
    v = str(valor).strip()
    if len(v) <= 4:
        return "***"
    return f"{v[:2]}***{v[-2:]}"
