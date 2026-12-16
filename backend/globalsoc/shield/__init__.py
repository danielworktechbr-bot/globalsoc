"""DEXX Shield — módulo defensivo anti-bomber do GlobalSOC.

Detecta sinais de zip/decompression bomb em ZIP/TAR **sem extrair** e
padrão de SMS/call bomber em logs próprios (CSV/JSON). Somente defesa:
nunca cria bombers, nunca envia SMS/ligação, nunca gera tráfego.
"""
from .archive import analisar_arquivo, analisar_arquivo_bytes
from .logs import analisar_logs, analisar_logs_texto
from .models import Finding, Report

__all__ = ["analisar_arquivo", "analisar_arquivo_bytes",
           "analisar_logs", "analisar_logs_texto", "Finding", "Report"]
