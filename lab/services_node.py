"""Runs the services module inside a lab VM, through the real engine and store but without the rest of the daemon.

  services_node.py run      applies /root/config.json, again whenever it changes, and keeps the module's tasks running.
                            /root/state.json plays ha and wan: {"ha_role", "gateways", "peer"}
  services_node.py unseal   opens the newest daily backup with the passphrase of /root/config.json and compares it
  services_node.py units    Debian's units that must be masked before the packages arrive

Leaves /run/status.json, /run/events.log and /run/apply.log (one line for each apply).
"""
import asyncio
import json
import sys
import time
from pathlib import Path

CONFIG, STATE = Path("/root/config.json"), Path("/root/state.json")


async def run():
    from argos.contracts import VAR, Context
    from argos.engine import ApplyError, Engine, load_document
    from argos.modules.services import module
    from argos.store import Store

    store = Store(VAR / "argos.db")
    engine = Engine([module], store)
    ctx = Context(node="a", get_config=engine.running_config, store=store)
    log = open("/run/events.log", "a", buffering=1)
    store.subscribe(lambda kind, e: kind == "event" and log.write(f"{e['level']} {e['source']}: {e['message']}\n"))
    task, seen = None, None
    while True:
        ctx.state.update(json.loads(STATE.read_text()))
        stamp = CONFIG.stat().st_mtime_ns
        if stamp != seen:
            seen = stamp
            try:
                n = await asyncio.to_thread(engine.apply, load_document(json.loads(CONFIG.read_text())), "lab", "", None, False)
                said = f"ok {n}"
            except ApplyError as e:
                said = f"refused {e.errors}"
            except ValueError as e:
                said = f"refused {e}"
            with open("/run/apply.log", "a") as f:
                f.write(said + "\n")
        if task is None:
            task = asyncio.create_task(module.run(ctx))
        if task.done():
            task.result()
        Path("/run/status.new").write_text(json.dumps(await asyncio.to_thread(module.status)))
        Path("/run/status.new").replace("/run/status.json")
        await asyncio.sleep(0.5)


def unseal():
    from argos.auth import unseal
    from argos.modules import services
    phrase = json.loads(CONFIG.read_text())["services"]["auto_backup_passphrase"]
    newest = services.BACKUPS / services.Services.backups()[0]["name"]
    assert newest.stat().st_mode & 0o777 == 0o600 and phrase not in newest.read_text()
    doc = unseal(newest.read_text(), phrase)
    kept = json.loads(Path(f"/var/lib/argos/revisions/{doc['revision']}.json").read_text())
    # The first copy may be older than the correction of the clock, which starts one hour late.
    assert doc["config"] == kept["config"] and abs(time.time() - doc["ts"]) < 7200


def units():
    from argos.packages import CATALOG
    print(*(u for p in CATALOG.values() for u in p["units"]), "chrony.service")


if __name__ == "__main__":
    if sys.argv[1:] == ["run"]:
        asyncio.run(run())
    else:
        {"unseal": unseal, "units": units}[sys.argv[1]]()
