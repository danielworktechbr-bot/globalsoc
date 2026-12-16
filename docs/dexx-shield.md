# DEXX Shield — módulo anti-bomber do GlobalSOC

O DEXX Shield nasceu como ferramenta separada e foi **fundido ao GlobalSOC**
como módulo defensivo (`backend/globalsoc/shield/`): uma ferramenta só,
uma base só. Ele detecta sinais de *bomber* antes do estrago:

1. **Zip bomb / decompression bomb** — analisa ZIP e TAR **sem extrair
   nada**, lendo só os metadados (taxa de expansão, tamanho declarado,
   entradas, aninhamento, travessia de caminho `../`, duplicados,
   criptografadas, links). Referências: CWE-409, CWE-400, CWE-22.
2. **SMS/call bomber** — lê um log que você já tem (CSV/JSON do seu
   sistema, gateway ou operadora) e procura o padrão de flood contra um
   destino: rajada em 60s/10min, muitos remetentes, conteúdo repetido,
   SMS+ligação juntos. Destino mascarado no relatório (LGPD).

> ⚠️ **Somente defesa.** O módulo não cria zip bomb, não envia SMS, não
> faz ligação e não gera tráfego. Pontua o risco (0–100) e explica o
> porquê, para decidir antes de extrair ou comprovar um flood.

## Como usar

```bash
# CLI (código de saída 2 quando score >= 70, útil em pipeline/upload)
PYTHONPATH=backend python3 -m globalsoc.cli shield arquivo suspeito.zip
PYTHONPATH=backend python3 -m globalsoc.cli shield logs examples/logs-exemplo.csv --json
```

API (corpo bruto, análise em memória, conteúdo não gravado; papel
`operator` quando a autenticação está ativa; rate limit próprio):

- `POST /api/shield/archive` — arquivo até 25 MB, header `X-Filename`
  é só rótulo (basename), nunca caminho a abrir.
- `POST /api/shield/logs` — log CSV/JSON até 5 MB.

Dashboard: seção **“DEXX Shield — defesa anti-bomber”** com envio de
arquivo/log e resultado explicado.

## Proteções da própria análise

- Nada é extraído para o disco; ZIP é lido pelo diretório central e TAR
  só pelos cabeçalhos, com teto de 256 MB descomprimidos varridos e de
  200 mil entradas/registros (anti-DoS contra a própria ferramenta).
- Tamanho de upload limitado (413 acima do teto), nome sanitizado,
  auditoria registra só tipo/tamanho/score — nunca o conteúdo.
- 7z/RAR não são analisados por metadados nesta versão; a ferramenta
  informa isso em vez de extrair para conferir.

## Limitações honestas

- Taxa alta nem sempre é ataque: logs e imagens de disco comprimem muito
  de forma legítima. Score é triagem, não sentença.
- Score baixo nos metadados **não garante** conteúdo seguro.
- Limiares de log são heurísticos: campanha legítima concentrada pode
  pontuar. Confirme com quem disparou.
- Use apenas logs próprios ou com autorização (LGPD).

---

# Como funciona, em linguagem simples

## Zip bomb

Imagine uma mala pequena com um bilhete do lado de fora dizendo:
"dentro cabem 45 terabytes". Você não precisa abrir a mala para desconfiar —
basta ler o bilhete. É isso que o DEXX Shield faz: lê o "bilhete"
(os metadados do ZIP/TAR: tamanho de cada arquivo expandido, quantidade de
arquivos, caminhos) e calcula a taxa de expansão **sem descompactar nada**.

Se um arquivo de poucos kilobytes declara expandir para gigabytes, com
milhares de entradas ou arquivos compactados dentro de arquivos compactados,
o score sobe e a recomendação é não extrair.

Um antivírus pode ou não sinalizar esse arquivo dependendo da configuração;
por isso a conferência de metadados antes da extração é uma camada extra de
defesa — especialmente em upload de arquivos, e-mail e automações que
descompactam sozinhas.

## SMS/call bomber

Quem sofre flood recebe dezenas/centenas de SMS ou ligações em minutos,
muitas vezes de remetentes diferentes. No log, isso vira um padrão
mensurável: muitos eventos para o **mesmo destino** em janela curta.

O DEXX Shield conta os eventos por destino em janelas de 60 segundos e
10 minutos, conta remetentes distintos e conteúdo repetido, e pontua.
A defesa prática que o relatório recomenda é **limite por destino**
(rate limit), porque bloquear um remetente só não resolve envio distribuído.
