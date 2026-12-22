#!/usr/bin/env python3
"""Roda as consultas da biblioteca KQL contra dados de teste no emulador do Kusto.

Cada arquivo testes/kql/<id>.json traz as tabelas com linhas fictícias (ataque
plantado e ruído) e o que a consulta data/kql/<id>.yaml precisa devolver. O
script cria as tabelas no emulador, executa a consulta exatamente como está na
biblioteca e grava o resultado em data/kql_testes.json, que o site mostra na
página de cada consulta.

O emulador roda num contêiner (mcr.microsoft.com/azuredataexplorer/kustainer-linux),
sem conta e sem Azure. Uso: python3 scripts/testar_kql.py [http://localhost:8080]
"""
import csv
import datetime
import io
import json
import pathlib
import sys
import urllib.error
import urllib.request

import yaml

RAIZ = pathlib.Path(__file__).resolve().parent.parent
TESTES = RAIZ / "testes" / "kql"
SAIDA = RAIZ / "data" / "kql_testes.json"
DB = "NetDefaultDB"


def chamar(base, rota, csl):
    corpo = json.dumps({"db": DB, "csl": csl}).encode()
    req = urllib.request.Request(f"{base}/v1/rest/{rota}", data=corpo,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            dados = json.load(r)
    except urllib.error.HTTPError as e:
        raise SystemExit(f"Erro do emulador em {rota}: {e.read().decode()[:600]}\n{csl[:300]}")
    t = dados["Tables"][0]
    nomes = [c["ColumnName"] for c in t["Columns"]]
    return [dict(zip(nomes, linha)) for linha in t["Rows"]]


def csv_inline(colunas, linhas, base_tempo):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    for l in linhas:
        valores = []
        for nome, tipo in colunas.items():
            if nome == "TimeGenerated":
                valores.append((base_tempo + datetime.timedelta(minutes=l["min"])).strftime("%Y-%m-%dT%H:%M:%SZ"))
            else:
                valores.append(l.get(nome, ""))
        w.writerow(valores)
    return buf.getvalue()


def bate(linha, criterio):
    return all(str(linha.get(k)) == str(v) for k, v in criterio.items())


def testar(base, arq, consultas):
    t = json.loads(arq.read_text(encoding="utf-8"))
    cid = t["consulta"]
    query = consultas[cid]["query"]
    # Começo da hora cheia de três horas atrás: as linhas caem na mesma janela de uma hora
    # e dentro do último dia, como nos filtros ago(1d) e bin(TimeGenerated, 1h).
    agora = datetime.datetime.now(datetime.timezone.utc).replace(minute=0, second=0, microsecond=0)
    base_tempo = agora - datetime.timedelta(hours=3)
    grupos = {}
    for nome, tab in t["tabelas"].items():
        cols = ", ".join(f"{c}:{tipo}" for c, tipo in tab["colunas"].items())
        chamar(base, "mgmt", f".drop table {nome} ifexists")
        chamar(base, "mgmt", f".create table {nome} ({cols})")
        chamar(base, "mgmt", f".ingest inline into table {nome} <|\n" + csv_inline(tab["colunas"], tab["linhas"], base_tempo))
        for l in tab["linhas"]:
            grupos[l["_grupo"]] = grupos.get(l["_grupo"], 0) + 1
    resultado = chamar(base, "query", query)
    falhas = []
    for c in t.get("deve_aparecer", []):
        if not any(bate(l, c) for l in resultado):
            falhas.append("não encontrou " + ", ".join(f"{k} = {v}" for k, v in c.items()))
    for c in t.get("nao_deve_aparecer", []):
        if any(bate(l, c) for l in resultado):
            falhas.append("devolveu ruído " + ", ".join(f"{k} = {v}" for k, v in c.items()))
    return cid, {
        "passou": not falhas,
        "falhas": falhas,
        "grupos": [{"nome": g, "linhas": n} for g, n in grupos.items()],
        "linhas_plantadas": sum(grupos.values()),
        "linhas_devolvidas": len(resultado),
        "esperados": len(t.get("deve_aparecer", [])),
        "ruidos": len(t.get("nao_deve_aparecer", [])),
        "nota": t.get("nota", ""),
        "arquivo": f"testes/kql/{arq.name}",
    }


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"
    consultas = {}
    for f in (RAIZ / "data" / "kql").glob("*.yaml"):
        q = yaml.safe_load(f.read_text(encoding="utf-8"))
        consultas[q["id"]] = q
    versao = chamar(base, "mgmt", ".show version")[0]
    hoje = datetime.date.today().isoformat()
    saida = {}
    for arq in sorted(TESTES.glob("*.json")):
        cid, r = testar(base, arq, consultas)
        r["data"] = hoje
        r["motor"] = versao.get("ProductVersion") or versao.get("BuildVersion") or ""
        saida[cid] = r
        print(("passou " if r["passou"] else "FALHOU ") + cid, *r["falhas"], sep="\n  ")
    SAIDA.write_text(json.dumps(saida, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return 0 if all(r["passou"] for r in saida.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
