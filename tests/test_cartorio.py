"""The profile must fit the model, and broad domains must never beat the phishing lists."""
import json
import pathlib

from argos.model import Dns, DnsPolicy, Rule, norm_domain, norm_port

DOC = json.loads((pathlib.Path(__file__).parents[1] / "argos/data/cartorio.json").read_text())
BROAD = {"org.br", "amazonaws.com", "windows.net", "googleusercontent.com", "googleapis.com"}


def test_groups():
    ids = [g["id"] for g in DOC["allow"]]
    domains = [d for g in DOC["allow"] for d in g["domains"]]
    assert len(set(ids)) == len(ids) and len(set(domains)) == len(domains)
    for g in DOC["allow"]:
        assert g["level"] in ("required", "optional", "depends") and g["domains"]
        assert (g["level"] == "depends") == bool(g.get("states"))
        assert g["level"] != "required" or g["default"] and not g["strict_only"]
        assert all(norm_domain(d) == d and source for d, source in g["domains"].items())
        assert g["strict_only"] or not BROAD & set(g["domains"])


def test_fits_the_model():
    allowed = [d for g in DOC["allow"] if not g["strict_only"] for d in g["domains"]]
    assert {"gov.br", "jus.br", "registrocivil.org.br"} <= set(DnsPolicy(id="default", name="x", allowed_domains=allowed).allowed_domains)
    Dns(**DOC["block"]["dns"])
    for r in DOC["block"]["rules"]:
        Rule(**r)
    for p in DOC["ports"]:
        assert norm_port(p["port"]) == p["port"] and p["protocol"] in ("tcp", "udp", "tcp_udp") and p["source"]
