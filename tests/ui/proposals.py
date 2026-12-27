"""Corrections of generated offices, one JSON per line, for propose.mjs."""
import json
import random
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parents[2])]
import planted
from argos import analysis
from argos.model import Config
from test_analysis import propose

start, many = map(int, sys.argv[1:])
for seed in range(start, start + many):
    cfg = Config.parse_obj(planted.combined(random.Random(seed))[0])
    doc = json.loads(cfg.json())
    for f in analysis.findings(cfg, "a"):
        if f["change"]:
            print(json.dumps({"id": f"seed {seed} {f['id']}", "before": doc, "change": f["change"], "after": propose(doc, f["change"])}))
