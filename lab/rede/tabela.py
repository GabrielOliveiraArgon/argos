"""tabela.py COMMIT: writes docs/TESTES_REDE.md from lab/rede/resultado.

*.json there came from a VM, codigo/*.json from the laptop (same engine and real packets, in namespaces), and antes/*.json
from the same cases on the ARGOS before the fixes. A run that comes later wins over an earlier one of the same case."""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
AREAS = {"RG": "Regras", "RD": "Redirecionamentos e NAT", "RT": "Roteamento", "LK": "Links e failover", "HA": "Alta disponibilidade", "VI": "IP virtual",
         "WG": "VPN WireGuard", "OV": "VPN OpenVPN", "IP": "VPN IPsec", "VN": "VPNs em conjunto", "HV": "VPN com dois firewalls", "BW": "Banda", "V6": "IPv6",
         "DH": "Links por DHCP", "DN": "DNS e nomes com dois firewalls", "PR": "Entrada do segundo firewall", "DV": "Edição, nomes, IP público e DDNS"}


def le(folder):
    """The cases in the folder and in its rounds, which are the subfolders named by date."""
    rows = {}
    for f in sorted([*folder.glob("*.json"), *folder.glob("[0-9]*/*.json")], key=lambda p: p.stat().st_mtime):
        rows.update({r["id"]: r for r in json.loads(f.read_text())})
    return rows


def celula(text):
    return re.sub(r"\s+", " ", text).replace("|", "\\|").replace("<", "&lt;")


def main(commit):
    base = HERE / "resultado"
    vm, code, before = le(base), le(base / "codigo"), le(base / "antes")
    rows = {**code, **vm}
    bad = [r for r in rows.values() if not r["passou"]]
    fixed = sorted(i for i, r in before.items() if not r["passou"] and rows.get(i, {}).get("passou"))
    missing = [i for i in fixed if "campo desconhecido" in before[i]["detalhe"]]
    seen = sorted({int(n) for r in rows.values() for n in re.findall(r"\bR(\d\d)\b", r["situacao"])})
    out = ["# Testes de rede", "",
           f"{len(rows)} situações diferentes, tabela gerada no commit `{commit}`: **{len(rows) - len(bad)} passaram e {len(bad)} falharam**. "
           f"{sum(i in vm for i in rows)} rodaram em VM Debian 13 e {sum(i not in vm for i in rows)} só em código.", "",
           "Em todas, o motor real do ARGOS aplica a configuração e pacotes reais atravessam o firewall. \"VM\" quer dizer dentro de uma VM Debian 13; "
           "\"código\" quer dizer o mesmo teste fora de VM. Os computadores, as operadoras e a internet são simulados. "
           "As rodadas foram feitas em grupos, durante as correções: vale o último resultado de cada situação.", "",
           f"**O que mudou no ARGOS:** {len(fixed)} destes testes falhavam antes e agora passam, {len(missing)} deles porque usam uma opção que ainda não existia "
           "e os outros por defeito corrigido. Estão marcados com \"falhava antes\". "
           f"No ARGOS de antes rodaram {len(before)} das {len(rows)}, então {len(fixed)} é o mínimo.", "",
           f"**Reclamações reais de outros firewalls cobertas:** {', '.join(f'R{n:02d}' for n in seen)}.", ""]
    notes = HERE / "nao_testado.md"
    out += [notes.read_text().strip(), ""]
    if bad:
        out += ["## Falhas em aberto", ""] + [f"- {r['id']}: {celula(r['situacao'])}. {celula(r['detalhe'])}" for r in bad] + [""]
    out += ["| Área | Testes | Passaram | Em VM |", "|---|---|---|---|"]
    for a, name in AREAS.items():
        ids = [i for i in rows if i[:2] == a]
        if ids:
            out.append(f"| {name} | {len(ids)} | {sum(rows[i]['passou'] for i in ids)} | {sum(i in vm for i in ids)} |")
    for a, name in AREAS.items():
        ids = sorted(i for i in rows if i[:2] == a)
        if ids:
            out += ["", f"## {name}", "", "| Nº | Situação | Esperado | Resultado | Onde |", "|---|---|---|---|---|"]
            for i in ids:
                r = rows[i]
                result = ("passou" + (" (falhava antes)" if i in fixed else "")) if r["passou"] else "**falhou**"
                out.append(f"| {i} | {celula(r['situacao'])} | {celula(r['esperado'])} | {result} | {'VM' if i in vm else 'código'} |")
    (HERE.parents[1] / "docs/TESTES_REDE.md").write_text("\n".join(out) + "\n")
    print(len(rows), "casos,", len(bad), "falhas,", len(fixed), "falhavam antes")


if __name__ == "__main__":
    main(sys.argv[1])
