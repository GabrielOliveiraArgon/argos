"""The table of what was tried, docs/SITUACOES.md: runs tests/test_situations_*.py and reads the PASS and FAIL lines of lab logs.

    python lab/situations.py [LAB_LOG ...]      a log is named after its script: test_dns.log came from lab/test_dns.sh
"""
import collections
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
AREAS = dict(lists="Listas de bloqueio", dns="Sites e DNS", dhcp="DHCP", update="Atualização", ids="Proteção contra invasões", feeds="Listas de ameaças e países",
             portal="Portal de visitantes", devices="Controle por IP e MAC", backup="Cópia e restauração", pfsense="Importação do pfSense",
             records="Registros, métricas e entrada no painel", services="Avisos, Nagios, DDNS, nobreak e pacotes", better="Onde outra ferramenta era melhor")
RESULT = {"passed": "passou", "failed": "**falhou**", "skipped": "não rodou"}
NUMBER = re.compile(r"\b(P\d\d)\b(?:: )?")


LIMITS = """- Os resultados em VM são com 2 GB de memória no firewall, o mínimo pedido. Com 512 MB e o disco ocupado, o DNS quase parou de responder.
- Não houve rodada de 24 ou 72 horas seguidas (P14), nem comparação do uso de processador entre versões (P15).
- Grupo por MAC leva até uns 5 segundos depois de um IP novo e não funciona atrás de outro roteador, que esconde o MAC.
- Uma exceção escrita dentro de uma lista já baixada só passa a valer quando a lista for baixada de novo com alguma mudança.
- Acima de 1000 consultas de DNS por segundo de um só endereço, o excesso é ignorado e o administrador é avisado. Servidor que passe disso vai em "Aparelhos sem limite".
- Uma instalação que falha devolve endereços, rotas, DNS e serviços. Regras de firewall digitadas à mão, sem arquivo, não voltam.""".splitlines()


class Collect:
    def __init__(self):
        self.docs, self.got = {}, {}

    def pytest_collection_modifyitems(self, items):
        for i in items:
            name = i.callspec.id if hasattr(i, "callspec") else ""
            name = name.encode().decode("unicode_escape") if "\\" in name else name
            doc = " ".join((i.function.__doc__ or i.name).split())
            self.docs[i.nodeid] = i.path.stem.removeprefix("test_situations_"), name if " => " in name else doc

    def pytest_runtest_logreport(self, report):
        if report.when == "call" or report.outcome != "passed":
            self.got[report.nodeid] = report.outcome


def cell(text):
    return text.replace("|", "\\|").replace("\n", " ").replace("<", "&lt;")


def row(text, result):
    number, text = NUMBER.search(text), NUMBER.sub("", text, 1)
    what, _, want = text.partition(" => " if " => " in text else ": ")
    return f"| {number[1] if number else ''} | {cell(what)} | {cell(want)} | {result} |"


def main(logs):
    seen, commit = Collect(), subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], text=True).strip()
    code = pytest.main(["-q", "-p", "no:warnings", "--tb=short", *map(str, sorted((ROOT / "tests").glob("test_situations_*.py")))], plugins=[seen])
    areas, per = collections.defaultdict(list), collections.defaultdict(lambda: [0, 0, 0])
    for id_, (area, text) in seen.docs.items():
        result = seen.got.get(id_, "skipped")
        areas[area].append((text, RESULT[result]))
        for n in NUMBER.findall(text):
            per[n][0 if result == "passed" else 2] += 1
    labs = {}
    for log in map(Path, logs):
        labs[log.stem] = [(m[2], m[1]) for m in re.finditer(r"^(PASS|FAIL) (.*)$", log.read_text(), re.M)]
        for text, result in labs[log.stem]:
            for n in NUMBER.findall(text):
                per[n][1 if result == "PASS" else 2] += 1
    code_ok = sum(r == "passou" for rows in areas.values() for _, r in rows)
    lab_ok = sum(r == "PASS" for rows in labs.values() for _, r in rows)
    out = ["# Situações testadas", "", f"Versão testada: `{commit}`. Gerado por `lab/situations.py`, não edite à mão.", "",
           f"- **{sum(map(len, areas.values()))} situações em código**, {code_ok} passaram. Conferem as decisões e os arquivos que o ARGOS gera, sem rede de verdade.",
           f"- **{sum(map(len, labs.values()))} verificações em máquinas virtuais** com Debian 13, {lab_ok} passaram. Usam os programas reais e tráfego real.", "",
           "O número (P01 a P64) liga o teste à reclamação feita sobre outra ferramenta.", "", "## Por reclamação", "",
           "| Nº | Em código | Em VM | Falhas |", "| --- | --- | --- | --- |"]
    out += [f"| P{n:02} | {a or ''} | {b or ''} | {c or ''} |" for n in range(1, 65) for a, b, c in [per[f"P{n:02}"]]]
    out += ["", "Linha vazia: não foi testada aqui.", "", "## Limites conhecidos", "", *LIMITS]
    for area, title in AREAS.items():
        out += ["", f"## {title}", "", "| Nº | Situação | Esperado | Resultado |", "| --- | --- | --- | --- |"] + [row(*x) for x in areas.get(area, [])]
    for name, rows in labs.items():
        out += ["", f"## Em VM: lab/{name}.sh", "", "| Nº | Verificação | Resultado |", "| --- | --- | --- |"]
        for text, result in rows:
            n = NUMBER.search(text)
            out.append(f"| {n[1] if n else ''} | {cell(NUMBER.sub('', text, 1) if n else text)} | {'passou' if result == 'PASS' else '**falhou**'} |")
    (ROOT / "docs" / "SITUACOES.md").write_text("\n".join(out) + "\n", "utf-8")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
