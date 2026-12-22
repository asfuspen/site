#!/usr/bin/env python3
"""Confere as páginas da Microsoft Learn citadas nos artigos.

Para cada link de learn.microsoft.com encontrado em content/posts, baixa a
página, guarda a data que a própria Microsoft publica (meta ms.date) e um
retrato do texto principal. Quando o texto muda entre uma conferência e
outra, registra a data e os trechos que entraram e saíram.

Saídas:
  data/fontes.json           estado de cada fonte, lido pelo Hugo
  fontes/textos/<id>.txt     último texto conferido de cada fonte (para o diff)

Só usa a biblioteca padrão do Python. Uso: python3 scripts/fontes.py
"""
import datetime
import difflib
import hashlib
import html
import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.request

RAIZ = pathlib.Path(__file__).resolve().parent.parent
POSTS = RAIZ / "content" / "posts"
ESTADO = RAIZ / "data" / "fontes.json"
TEXTOS = RAIZ / "fontes" / "textos"
MAX_TRECHOS = 12
MAX_CARACTERES = 400

LINK = re.compile(r"https://learn\.microsoft\.com/[^\s)>\"'\]]+")


def normalizar(url):
    url = url.split("#", 1)[0].split("?", 1)[0].rstrip(".,;:")
    return url


def ident(url):
    return hashlib.sha1(url.lower().encode()).hexdigest()[:12]


def links_dos_posts():
    """Devolve {url: [slugs que citam]} para os artigos em português e inglês."""
    achados = {}
    for arq in sorted(POSTS.glob("*/index*.md")):
        slug = arq.parent.name
        for m in LINK.finditer(arq.read_text(encoding="utf-8")):
            url = normalizar(m.group(0))
            achados.setdefault(url, set()).add(slug)
    return {u: sorted(s) for u, s in achados.items()}


def baixar(url):
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (verificador de fontes de um blog estatico)",
        "Accept-Language": "en-US,en;q=0.8",
    })
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.status, r.geturl(), r.read().decode("utf-8", "replace")


def meta(pagina, nome):
    m = re.search(r'<meta\s+name="%s"\s+content="([^"]*)"' % re.escape(nome), pagina, re.I)
    return html.unescape(m.group(1)).strip() if m else ""


def data_ms(valor):
    """ms.date vem como AAAA-MM-DDT00:00:00Z ou MM/DD/AAAA. Devolve AAAA-MM-DD ou vazio."""
    if re.match(r"\d{4}-\d{2}-\d{2}", valor):
        valor = valor[:10]
    for fmt in ("%m/%d/%Y", "%Y-%m-%d"):
        try:
            return datetime.datetime.strptime(valor, fmt).date().isoformat()
        except ValueError:
            pass
    return ""


def texto_principal(pagina):
    """Extrai o texto do <main>, sem scripts, estilos nem marcação, em blocos."""
    m = re.search(r"<main\b.*?</main>", pagina, re.S | re.I)
    corpo = m.group(0) if m else pagina
    # O texto do artigo começa no título; antes dele só há botões da página.
    h1 = re.search(r"<h1\b", corpo, re.I)
    if h1:
        corpo = corpo[h1.start():]
    corpo = re.sub(r"<(script|style|svg|noscript)\b.*?</\1>", " ", corpo, flags=re.S | re.I)
    # Partes da página que mudam sem relação com o conteúdo.
    corpo = re.sub(r'<(div|section|ul|nav)\b[^>]*(feedback|contributors|page-metadata|ms--additional-resources)[^>]*>.*?</\1>',
                   " ", corpo, flags=re.S | re.I)
    corpo = re.sub(r"</(p|li|h[1-6]|tr|pre|div|td|th|dd|dt)>", "\n", corpo, flags=re.I)
    corpo = re.sub(r"<br\s*/?>", "\n", corpo, flags=re.I)
    corpo = re.sub(r"<[^>]+>", " ", corpo)
    corpo = html.unescape(corpo)
    linhas = [re.sub(r"\s+", " ", l).strip() for l in corpo.split("\n")]
    return "\n".join(l for l in linhas if l)


def recorte(texto):
    if len(texto) > MAX_CARACTERES:
        texto = texto[:MAX_CARACTERES].rsplit(" ", 1)[0] + " ..."
    return texto


def foco(a, b, contexto=10):
    """Para um parágrafo alterado, devolve só a parte que mudou, com algumas palavras em volta."""
    pa, pb = a.split(), b.split()
    i = 0
    while i < min(len(pa), len(pb)) and pa[i] == pb[i]:
        i += 1
    j = 0
    while j < min(len(pa), len(pb)) - i and pa[-1 - j] == pb[-1 - j]:
        j += 1
    def corte(p):
        ini, fim = max(0, i - contexto), len(p) - max(0, j - contexto)
        return ("... " if ini else "") + " ".join(p[ini:fim]) + (" ..." if fim < len(p) else "")
    return corte(pa), corte(pb)


def trechos(antes, depois):
    saida = []
    sm = difflib.SequenceMatcher(None, antes.splitlines(), depois.splitlines(), autojunk=False)
    for op, a1, a2, b1, b2 in sm.get_opcodes():
        if op == "equal":
            continue
        saiu, entrou = sm.a[a1:a2], sm.b[b1:b2]
        if op == "replace" and len(saiu) == len(entrou):
            pares = [foco(x, y) for x, y in zip(saiu, entrou)]
            saiu, entrou = [x for x, _ in pares], [y for _, y in pares]
        saida += [{"tipo": "saiu", "texto": recorte(t)} for t in saiu if t.strip()]
        saida += [{"tipo": "entrou", "texto": recorte(t)} for t in entrou if t.strip()]
        if len(saida) >= MAX_TRECHOS:
            break
    return saida[:MAX_TRECHOS]


def main():
    hoje = datetime.date.today().isoformat()
    estado = {}
    if ESTADO.exists():
        estado = {f["url"]: f for f in json.loads(ESTADO.read_text(encoding="utf-8"))}
    TEXTOS.mkdir(parents=True, exist_ok=True)
    links = links_dos_posts()
    novo, falhas = [], 0
    for url, slugs in sorted(links.items()):
        f = dict(estado.get(url, {}))
        f.update({"url": url, "id": ident(url), "posts": slugs})
        try:
            status, final, pagina = baixar(url)
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            falhas += 1
            f["erro"] = str(getattr(e, "code", "") or e)[:120]
            f.setdefault("conferido_em", "")
            novo.append(f)
            print(f"falhou  {url}: {f['erro']}", file=sys.stderr)
            continue
        f.pop("erro", None)
        texto = texto_principal(pagina)
        h = hashlib.sha256(texto.encode()).hexdigest()
        titulo = re.search(r"<title>(.*?)</title>", pagina, re.S | re.I)
        f["titulo"] = html.unescape(titulo.group(1)).replace("| Microsoft Learn", "").strip() if titulo else url
        f["ms_date"] = data_ms(meta(pagina, "ms.date"))
        if final.split("#")[0] != url:
            f["redireciona_para"] = final
        arq = TEXTOS / f"{f['id']}.txt"
        if f.get("hash") and f["hash"] != h and arq.exists():
            f["mudou_em"] = hoje
            f["trechos"] = trechos(arq.read_text(encoding="utf-8"), texto)
            print(f"mudou   {url}")
        elif not f.get("hash"):
            f["primeira_conferencia"] = hoje
            print(f"nova    {url}")
        f["hash"] = h
        f["conferido_em"] = hoje
        arq.write_text(texto + "\n", encoding="utf-8")
        novo.append(f)
        time.sleep(0.5)
    ESTADO.write_text(json.dumps(novo, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"{len(novo)} fontes, {falhas} falhas")
    # Se tudo falhou, é problema de rede, não das fontes.
    return 1 if novo and falhas == len(novo) else 0


if __name__ == "__main__":
    sys.exit(main())
