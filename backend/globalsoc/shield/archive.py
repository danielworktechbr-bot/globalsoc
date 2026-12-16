"""Análise defensiva de arquivos compactados SEM extrair o conteúdo.

Detecta sinais clássicos de *decompression bomb* (zip bomb e variantes)
lendo apenas os metadados do diretório central do ZIP / cabeçalhos do TAR:

- taxa de compressão extrema (tamanho expandido >> tamanho do arquivo);
- tamanho total expandido muito grande;
- quantidade anormal de entradas;
- arquivos compactados aninhados (zip dentro de zip);
- caminhos com travessia de diretório (``../``) — risco ao extrair;
- nomes duplicados, entradas criptografadas e links simbólicos.

Nada é descompactado para o disco. A ferramenta nunca cria bombers;
ela apenas pontua o risco para você decidir antes de abrir/extrair.

Referências: CWE-409 (Improper Handling of Highly Compressed Data),
CWE-400 (Uncontrolled Resource Consumption), CWE-22 (Path Traversal).
"""
from __future__ import annotations

import io
import os
import tarfile
import zipfile
from collections import Counter
from pathlib import Path

from .models import Finding, Report, finalizar

EXT_COMPACTADAS = {".zip", ".jar", ".war", ".ear", ".apk", ".gz", ".tgz",
                   ".bz2", ".xz", ".7z", ".rar", ".tar", ".zst", ".lz4"}


def _fmt_bytes(n: float) -> str:
    for unidade in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unidade == "TB":
            return f"{n:.1f} {unidade}"
        n /= 1024
    return f"{n:.1f} TB"


def _pontuar(*, alvo: str, tamanho_arquivo: int, entradas: int,
             expandido: int, maior_taxa_entrada: float, aninhados: int,
             travessia: int, duplicados: int, criptografadas: int,
             links: int, formato: str) -> Report:
    achados: list[Finding] = []
    taxa = expandido / max(tamanho_arquivo, 1)

    if taxa >= 1000:
        achados.append(Finding("TAXA_EXTREMA", "Taxa de compressão extrema", "critica", 40,
            f"O arquivo de {_fmt_bytes(tamanho_arquivo)} declara expandir para "
            f"{_fmt_bytes(expandido)} ({taxa:,.0f}x). É a assinatura clássica de zip bomb.",
            "Não extraia. Isole o arquivo e trate como malicioso até prova em contrário."))
    elif taxa >= 100:
        achados.append(Finding("TAXA_ALTA", "Taxa de compressão muito alta", "alta", 30,
            f"Expansão declarada de {_fmt_bytes(expandido)} a partir de "
            f"{_fmt_bytes(tamanho_arquivo)} ({taxa:,.0f}x).",
            "Extraia somente em ambiente isolado, com limite de disco e de tamanho por arquivo."))
    elif taxa >= 20:
        achados.append(Finding("TAXA_ELEVADA", "Taxa de compressão elevada", "media", 15,
            f"Expansão declarada de {_fmt_bytes(expandido)} ({taxa:,.0f}x o tamanho do arquivo). "
            "Pode ser legítimo (logs, imagens de disco), mas merece conferência.",
            "Confira a origem e o tamanho esperado antes de extrair."))

    if expandido >= 10 * 1024**3:
        achados.append(Finding("EXPANDIDO_GIGANTE", "Tamanho expandido gigante", "alta", 25,
            f"Tamanho total declarado após expansão: {_fmt_bytes(expandido)}.",
            "Garanta cota de disco rígida antes de qualquer extração."))
    elif expandido >= 1024**3:
        achados.append(Finding("EXPANDIDO_GRANDE", "Tamanho expandido grande", "media", 15,
            f"Tamanho total declarado após expansão: {_fmt_bytes(expandido)}.",
            "Confira se há espaço e se esse tamanho faz sentido para o conteúdo esperado."))
    elif expandido >= 100 * 1024**2 and taxa >= 20:
        achados.append(Finding("EXPANDIDO_RELEVANTE", "Expansão relevante com taxa alta", "baixa", 8,
            f"Expande para {_fmt_bytes(expandido)} com taxa de {taxa:,.0f}x.",
            "Extraia com limite de tamanho configurado no descompactador."))

    if entradas >= 10_000:
        achados.append(Finding("MUITAS_ENTRADAS", "Quantidade anormal de entradas", "alta", 20,
            f"{entradas:,} entradas no arquivo. Bombers usam milhares de arquivos para travar "
            "antivírus, indexadores e o próprio sistema de arquivos.",
            "Não extraia em massa; inspecione a lista de nomes antes."))
    elif entradas >= 1_000:
        achados.append(Finding("ENTRADAS_ELEVADAS", "Muitas entradas", "media", 10,
            f"{entradas:,} entradas no arquivo.",
            "Confira se a quantidade é esperada para este tipo de pacote."))

    if aninhados >= 3:
        achados.append(Finding("ANINHAMENTO", "Arquivos compactados aninhados", "alta", 20,
            f"{aninhados} arquivos compactados dentro do arquivo. Camadas aninhadas são o "
            "mecanismo clássico para multiplicar a expansão a cada nível.",
            "Não extraia recursivamente. Analise cada camada separadamente, com limites."))
    elif aninhados >= 1:
        achados.append(Finding("ANINHADO", "Arquivo compactado aninhado", "baixa", 8,
            f"{aninhados} arquivo(s) compactado(s) dentro do arquivo.",
            "Analise a camada interna antes de extrair."))

    if travessia:
        achados.append(Finding("TRAVESSIA", "Caminho com travessia de diretório", "alta", 25,
            f"{travessia} entrada(s) com caminho tipo '../', que pode escrever fora da pasta "
            "de destino ao extrair (CWE-22).",
            "Use um extrator que bloqueie travessia e nunca extraia como administrador/root."))
    if duplicados:
        achados.append(Finding("DUPLICADOS", "Nomes de entrada duplicados", "media", 10,
            f"{duplicados} nome(s) repetido(s). Duplicação é usada para confundir scanners "
            "que leem só a primeira ou só a última entrada.",
            "Trate o arquivo como suspeito e compare com a origem oficial."))
    if criptografadas:
        achados.append(Finding("CRIPTOGRAFADO", "Entradas criptografadas", "baixa", 5,
            f"{criptografadas} entrada(s) com senha: o conteúdo não pode ser inspecionado "
            "por antivírus/scanner antes da abertura.",
            "Só abra se a senha veio de canal confiável e separado do arquivo."))
    if links:
        achados.append(Finding("LINKS", "Links simbólicos/físicos", "media", 10,
            f"{links} link(s) no arquivo, que podem apontar para fora da pasta de destino.",
            "Extraia com links desativados ou em ambiente isolado."))

    if not achados:
        achados.append(Finding("SEM_SINAIS", "Sem sinais de bomber nos metadados", "info", 0,
            "Taxa, tamanho expandido, entradas e caminhos dentro do esperado. "
            "Isso não garante que o conteúdo seja seguro — só que não há assinatura de bomber.",
            "Mantenha o antivírus atualizado e confira a origem do arquivo."))

    metricas = {
        "formato": formato,
        "tamanho_arquivo": _fmt_bytes(tamanho_arquivo),
        "tamanho_expandido_declarado": _fmt_bytes(expandido),
        "taxa_expansao": round(taxa, 1),
        "entradas": entradas,
        "maior_taxa_por_entrada": round(maior_taxa_entrada, 1),
        "compactados_aninhados": aninhados,
        "caminhos_com_travessia": travessia,
        "nomes_duplicados": duplicados,
        "entradas_criptografadas": criptografadas,
        "links": links,
    }
    return finalizar(alvo, "arquivo", achados, metricas)


# Teto de bytes descomprimidos lidos ao varrer cabeçalhos TAR (anti-DoS):
# um TAR.GZ bomba não pode obrigar o servidor a descomprimir sem limite.
MAX_TAR_SCAN_BYTES = 256 * 1024 * 1024
MAX_ENTRADAS = 200_000


class _LeitorLimitado(io.RawIOBase):
    """Envolve um fileobj e falha após MAX_TAR_SCAN_BYTES lidos."""

    def __init__(self, raw, limite=MAX_TAR_SCAN_BYTES):
        self._raw, self._limite, self._lidos = raw, limite, 0

    def readable(self):
        return True

    def seekable(self):
        return self._raw.seekable()

    def seek(self, pos, whence=0):
        return self._raw.seek(pos, whence)

    def tell(self):
        return self._raw.tell()

    def readinto(self, b):
        dados = self._raw.read(len(b))
        self._lidos += len(dados)
        if self._lidos > self._limite:
            raise ValueError(
                "Arquivo excede o teto de varredura de cabeçalhos "
                f"({self._limite // (1024 * 1024)} MB descomprimidos); "
                "trate como suspeito e não extraia.")
        b[:len(dados)] = dados
        return len(dados)


def _analisar_zip(fonte, alvo: str, tamanho: int) -> Report:
    with zipfile.ZipFile(fonte) as zf:
        infos = zf.infolist()
    if len(infos) > MAX_ENTRADAS:
        raise ValueError(f"Entradas demais para analisar com segurança "
                         f"({len(infos):,} > {MAX_ENTRADAS:,}); trate como suspeito.")
    nomes = [i.filename for i in infos]
    expandido = sum(i.file_size for i in infos)
    maior_taxa = max((i.file_size / max(i.compress_size, 1) for i in infos), default=0.0)
    aninhados = sum(1 for n in nomes if Path(n).suffix.lower() in EXT_COMPACTADAS)
    travessia = sum(1 for n in nomes
                    if n.startswith(("/", "\\")) or ".." in Path(n.replace("\\", "/")).parts)
    duplicados = sum(c - 1 for c in Counter(nomes).values() if c > 1)
    criptografadas = sum(1 for i in infos if i.flag_bits & 0x1)
    # Unix symlink: tipo de arquivo 0o120000 nos atributos externos.
    links = sum(1 for i in infos if (i.external_attr >> 16) & 0o170000 == 0o120000)
    return _pontuar(alvo=alvo, tamanho_arquivo=tamanho,
                    entradas=len(infos), expandido=expandido, maior_taxa_entrada=maior_taxa,
                    aninhados=aninhados, travessia=travessia, duplicados=duplicados,
                    criptografadas=criptografadas, links=links, formato="zip")


def _analisar_tar(fonte, alvo: str, tamanho: int) -> Report:
    bruto = fonte if hasattr(fonte, "read") else open(fonte, "rb")
    try:
        with tarfile.open(fileobj=_LeitorLimitado(bruto), mode="r:*") as tf:
            membros = tf.getmembers()  # só cabeçalhos; nada é extraído
    finally:
        if bruto is not fonte:
            bruto.close()
    if len(membros) > MAX_ENTRADAS:
        raise ValueError(f"Entradas demais para analisar com segurança "
                         f"({len(membros):,} > {MAX_ENTRADAS:,}); trate como suspeito.")
    nomes = [m.name for m in membros]
    expandido = sum(m.size for m in membros if m.isfile())
    aninhados = sum(1 for n in nomes if Path(n).suffix.lower() in EXT_COMPACTADAS)
    travessia = sum(1 for n in nomes
                    if n.startswith(("/", "\\")) or ".." in Path(n.replace("\\", "/")).parts)
    duplicados = sum(c - 1 for c in Counter(nomes).values() if c > 1)
    links = sum(1 for m in membros if m.issym() or m.islnk())
    return _pontuar(alvo=alvo, tamanho_arquivo=tamanho,
                    entradas=len(membros), expandido=expandido, maior_taxa_entrada=0.0,
                    aninhados=aninhados, travessia=travessia, duplicados=duplicados,
                    criptografadas=0, links=links, formato="tar")


def analisar_arquivo_bytes(dados: bytes, nome: str = "arquivo") -> Report:
    """Analisa ZIP/TAR em memória, sem extrair e sem tocar o disco.

    Usado pela API do GlobalSOC: o nome é só rótulo do relatório
    (basename), nunca um caminho a abrir.
    """
    alvo = Path(nome or "arquivo").name[:120] or "arquivo"
    buf = io.BytesIO(dados)
    if zipfile.is_zipfile(buf):
        buf.seek(0)
        return _analisar_zip(buf, alvo, len(dados))
    buf.seek(0)
    try:
        return _analisar_tar(buf, alvo, len(dados))
    except (tarfile.ReadError, EOFError, OSError):
        pass  # não é TAR legível: cai para formato não suportado abaixo
    achado = Finding("FORMATO_NAO_SUPORTADO", "Formato não analisável por metadados", "info", 0,
        "Não é ZIP nem TAR legível. Formatos como 7z/RAR exigem biblioteca própria; "
        "o DEXX Shield não tenta adivinhar nem extrai para conferir.",
        "Verifique no VirusTotal/antivírus e só extraia com limite de disco.")
    return finalizar(alvo, "arquivo", [achado],
                     {"formato": "desconhecido", "tamanho_arquivo": _fmt_bytes(len(dados))})


def analisar_arquivo(caminho: str | os.PathLike) -> Report:
    """Analisa um arquivo compactado sem extrair. Levanta ValueError se ilegível."""
    p = Path(caminho)
    if not p.is_file():
        raise ValueError(f"Arquivo não encontrado: {p}")
    if zipfile.is_zipfile(p):
        return _analisar_zip(p, str(p), p.stat().st_size)
    if tarfile.is_tarfile(p):
        return _analisar_tar(p, str(p), p.stat().st_size)
    return analisar_arquivo_bytes(p.read_bytes(), p.name)
