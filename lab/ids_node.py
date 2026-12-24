"""Runs inside the VMs of test_ids.sh: the real engine, store and sync with the firewall, devices, ids and ha modules.

  ids_node.py first            apply the first configuration on this node
  ids_node.py rules FILE       use FILE as if it had just been downloaded from LAB_URL
  ids_node.py daemon
"""
import asyncio
import json
import shutil
import sys
import time

from argos.modules import devices, firewall, ha, ids

LAB_URL = "https://rules.lab.invalid/lab.rules"
ids.ready = lambda: shutil.which("suricata") is not None      # the catalog may still say "unavailable"
CONFIG = {
    "packages": ["ids"], "dns": {"enabled": False}, "system": {"web_interfaces": ["lan", "sync", "mgmt"]},
    "ids": {"rule_urls": [LAB_URL]},
    "interfaces": [
        {"id": "wan1", "device": "wan0", "role": "wan", "mode": "static", "addresses": {"a": ["10.10.1.2/24"], "b": ["10.10.1.3/24"]}},
        {"id": "lan", "device": "lan0", "role": "lan", "mode": "static", "addresses": {"a": ["192.168.50.2/24"], "b": ["192.168.50.3/24"]}},
        {"id": "sync", "device": "sync0", "role": "sync", "mode": "static", "addresses": {"a": ["172.31.0.1/30"], "b": ["172.31.0.2/30"]}},
        {"id": "mgmt", "device": "mgmt0", "role": "sync"}],
    "gateways": [{"id": "g1", "interface": "wan1", "address": "10.10.1.1", "monitor": "10.10.1.1"}],
    "firewall": {"rules": [{"id": "lan_out", "action": "allow", "interfaces": ["lan"]}]},
    "ha": {"enabled": True, "sync_interface": "sync", "secret": "lab-only-" + "0" * 32,
           "nodes": {"a": {"name": "fw1", "sync_address": "172.31.0.1", "priority": 150},
                     "b": {"name": "fw2", "sync_address": "172.31.0.2", "priority": 100}},
           "virtual_ips": [{"id": "vlan", "interface": "lan", "address": "192.168.50.1/24", "vrid": 10},
                           {"id": "vwan", "interface": "wan1", "address": "10.10.1.4/24", "vrid": 11}]}}
MODULES = [firewall.module, devices.module, ids.module, ha.module]


def rules(path):
    from argos.engine import load_document
    source = next(iter(ids.sources(load_document({**CONFIG, "schema_version": 1}))))
    classes = ids.parse_classes(ids.CLASSES.read_text().splitlines())
    with open(path, "rb") as f:
        ids.write(ids.copy_of(source), ids.unpack(f, classes))
    ids.write(ids.DIR / "state.json", [json.dumps({source: {"updated": time.time(), "tried": time.time(), "error": None}})])


def daemon():
    import uvicorn
    from fastapi import Body, FastAPI
    from fastapi.responses import JSONResponse
    from argos import sync
    from argos.contracts import Context
    from argos.engine import ApplyError, Engine, load_document
    from argos.store import Store
    store = Store()
    eng = Engine(MODULES, store)
    ctx = Context(eng.node, eng.running_config, store)
    app = FastAPI()

    @app.middleware("http")
    async def admin(request, call_next):             # signing in belongs to the core's tests
        request.scope["argos_user"] = ("lab", "admin")
        return await call_next(request)
    app.include_router(sync.router(eng, ctx))
    app.include_router(ids.module.router(eng, ctx), prefix="/api/ids")

    @app.get("/test/state")
    def state():
        return {**{k: ctx.state.get(k) for k in ("ha_role", "peer")}, "ids": ids.module.status(),
                "events": [e["message"] for e in store.events(q="ids", limit=100)]}

    @app.post("/test/apply")
    def apply(part: dict = Body(...)):
        doc = eng.current()[1].document()
        doc.update(part)
        try:
            return {"revision": eng.apply(load_document(doc), "lab", "lab", confirm=False)}
        except (ApplyError, ValueError) as e:
            return JSONResponse({"error": repr(getattr(e, "errors", e))}, 422)

    @app.on_event("startup")
    async def start():
        async def ticks():
            while True:
                await asyncio.to_thread(eng.tick)
                await asyncio.sleep(1)
        app.state.tasks = [asyncio.create_task(c) for c in (ticks(), ha.module.run(ctx), devices.module.run(ctx), ids.module.run(ctx))]
    print("start:", eng.start(), flush=True)
    uvicorn.run(app, host="0.0.0.0", port=8443, ssl_certfile="/etc/argos/tls.crt", ssl_keyfile="/etc/argos/tls.key", access_log=False)


if __name__ == "__main__":
    if sys.argv[1] == "daemon":
        daemon()
    elif sys.argv[1] == "rules":
        rules(sys.argv[2])
    else:
        from argos.engine import Engine, load_document
        eng = Engine(MODULES)
        eng.set_node("a")
        print(eng.apply(load_document({**CONFIG, "schema_version": 1}), "lab", "first", confirm=False))
