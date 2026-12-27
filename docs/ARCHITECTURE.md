# ARGOS architecture

Details settled while building are in INTERFACES.md; where the two differ, INTERFACES.md wins.

A firewall, DNS filter and high-availability gateway for Debian 13, driven by a web
interface on one port (8443 by default). Clean-room: features of pfSense, AdGuard Home
and Pi-hole, none of their code, text, lists of theirs, icons or look.

## Stack
Debian packages only, so security updates come from Debian: nftables, unbound,
dnsmasq (DHCP only), keepalived (VRRP), conntrackd, Python 3.13 with python3-fastapi 0.115,
pydantic 2.10 (the model uses its built-in pydantic.v1), uvicorn 0.32, python3-httpx. No pip, no Node, no build step, no CDN.
Front end: plain ES modules, CSS and SVG served by the daemon. SQLite for logs and metrics.

## Shape
One systemd service, `argos.service` (`python3 -m argos`), installed in /opt/argos.
One configuration document (`argos/model.py`) -> pure renderers -> files in
/etc/argos/rendered -> validated by the real tool -> loaded.

Apply: validate -> render all -> stage -> check all -> save files -> module.apply in order.
Any failure restores the previous files and re-applies. After an apply started from the UI
the new configuration must be confirmed in 60 s or it is rolled back, so nobody locks
themselves out. Each confirmed configuration is a numbered revision that can be restored.

The rules stay loaded if the daemon dies or is stopped. At boot, `argos-firewall.service`
loads the last ruleset before the network comes up, without waiting for the daemon.

## Modules and owners (one writer per path)
| part | files |
| --- | --- |
| firewall | argos/modules/firewall.py, tests/test_firewall.py, lab/test_firewall.sh |
| network + wan | argos/modules/network.py, wan.py, tests/test_wan.py, lab/test_wan.sh |
| dns + dhcp | argos/modules/dns.py, dhcp.py, argos/lists.py, argos/data/*, tests/test_dns.py, tests/test_dhcp.py, lab/test_dns.sh |
| ha | argos/modules/ha.py, argos/sync.py, tests/test_ha.py, lab/test_ha.sh |
| core | argos/__main__.py, engine.py, auth.py, api.py, tests/test_core.py, tests/test_api.py, lab/test_core.sh |
| logs + metrics | argos/store.py, metrics.py, logs.py, tests/test_store.py, tests/test_logs.py, lab/test_logs.sh |
| ui | web/**, tests/ui/** |
| installer | argos/wizard.py, argos/setup_cli.py, tests/test_wizard.py, install.sh, packaging/**, README.md, lab/test_install.sh |
| feeds | argos/modules/feeds.py, tests/test_feeds.py, lab/test_feeds.sh |
| vpn | argos/modules/vpn.py, tests/test_vpn.py, lab/test_vpn.sh, packaging/units/ of its tools |
| qos | argos/modules/qos.py, tests/test_qos.py, lab/test_qos.sh |
| devices | argos/modules/devices.py, tests/test_devices.py, lab/test_devices.sh, web/pages/devices.js and its UI test |
| packages + updates | argos/packages.py, updater.py, migrate.py, data/packages.json, packaging/release.sh, packaging/update/**, tests/test_packages.py, test_updater.py, lab/test_update.sh |
| self-diagnosis | argos/analysis.py (pure), diagnosis.py, why.py, web/js/pages/diagnosis.js, tests/test_analysis.py, test_diagnosis.py, test_why.py, planted.py, lab/diagnosis_client.py, docs/AUTODIAGNOSTICO.md |
| services | argos/modules/services.py, argos/notify.py, tests/test_services.py, lab/test_services.sh, units |
| ids | argos/modules/ids.py, tests/test_ids.py, lab/test_ids.sh, units |
| portal | argos/modules/portal.py, argos/portal_app.py, web_portal/**, tests/test_portal.py, lab/test_portal.sh, units |
| extras | argos/modules/extras.py, tests/test_extras.py, lab/test_extras.sh, units |
| ui2 | web/pages/{vpn,qos,ids,portal,services,routing,packages,updates}.js and tests/ui for them |
| integrator | tests/test_model.py, docs/INTERFACES.md, docs/TEST_MATRIX.md, model.py, contracts.py, docs/ARCHITECTURE.md, lab/lab.py |

Each module file exposes `module = <instance>` implementing `contracts.Module`.

## Fixed facts the parts rely on
- nftables: ARGOS owns the tables `inet argos`, `inet argos_devices` and `inet argos_qos`, nothing else. Never `flush ruleset`.
  Replace the table atomically in one transaction. Sets named `alias_<id>`.
- Log prefix: `argos:<rule id>:<allow|drop|reject> ` (default drop: `argos:default:drop `), sent to NFLOG group 5.
  core/logs.py reads group 5 through ulogd2 (JSON to a unix socket or file under /run/argos), so nothing floods the kernel log.
- Counters: every rule carries a named counter `r_<rule id>`.
- Firewall marks: 0x100 + n for gateway n (1-based index in cfg.gateways, disabled ones included),
  mask 0xfff. Routing table 100 + n. The firewall sets and
  restores marks (ct mark); wan owns `ip rule`, the tables and the main default route.
  Traffic without a policy follows the main table; replies to inbound WAN connections leave
  through the WAN they came in on (firewall saves the mark by ingress interface).
- When a gateway goes down wan removes its `ip rule` so pinned traffic falls back to the main
  route, and flushes the conntrack entries that carry its mark.
- Automatic input accepts, before the user's rules: loopback, established, ICMP needed for
  operation, DHCP and DNS from lan/opt when enabled, web and SSH ports from system.web_interfaces
  (default lan and sync), VRRP between nodes, and conntrackd (UDP 3780) and the web port from
  the peer's sync_address on the sync interface. These anti-lockout rules cannot be removed.
- unbound listens on 53 on all addresses with `ip-freebind`/`interface-automatic` so virtual IPs work.
  dnsmasq runs with `port=0`. DHCP serves only while ha_role is standalone or master.
- keepalived notifies the daemon through /run/argos/ha.state (one word: MASTER, BACKUP, FAULT).
- Service units are ARGOS's own (packaging/): argos-unbound, argos-dnsmasq, argos-keepalived,
  argos-conntrackd, argos-ulogd. Distribution units of those packages are disabled by the installer.
  Each runs `<tool> -c /etc/argos/rendered/<file>`; module.apply starts, reloads or stops its unit.
- Secrets (password hashes, totp secrets, ha.secret) leave the API as "__secret__"; a PUT
  carrying "__secret__" keeps the stored value.

## Engine interface (argos/engine.py), used by api, sync and the CLI
    engine.current() -> (revision: int, config: Config, sha256: str)     the confirmed document
    engine.apply(config, user, comment, revision=None, confirm=True) -> int
        thread-safe, one at a time. confirm=True starts the 60 s rollback timer. sync passes
        revision=N, confirm=False. Raises argos.engine.ApplyError(errors: list[{path,message}]).
    engine.confirm(), engine.rollback(), engine.pending() -> None | {revision, expires_at}
    engine.on_confirmed(callback(revision, config, sha256))               sync registers here
    argos/sync.py: `def router(engine, ctx) -> fastapi.APIRouter` with /ha/* and /api/ha/* (the api
        module mounts it; admin check through argos.auth.require_admin dependency)
CLI: `argos daemon | setup | status | apply FILE | rollback | render --out DIR | passwd USER`.

argos/metrics.py: `async def run(ctx)` sampler and `snapshot(ctx) -> dict` (the live figures of /api/status).
argos/logs.py: `async def run(ctx)` reads the firewall log. DNS log tailing belongs to modules/dns.py, which calls store.add_dns.
store.subscribe(callback(kind, item)) feeds /api/stream with "event", "dns" and "fw" items.

## Store (argos/store.py, SQLite WAL, thread-safe, batched)
    event(level, source, message, data=None)        level: info|warn|error|critical; message in pt-BR
    add_dns(rows)   row: ts, client, name, qtype, status(allowed|blocked|cached|error), reason, policy, ms
    add_fw(rows)    row: ts, rule, action, iface_in, iface_out, proto, src, sport, dst, dport, length
    metric(name, value, label="")                   sampled every 10 s, rolled up to 5 min after 24 h
    events(...), dns(...), fw(...)                  filters + before-id paging
    series(name, label, since, until, points)

Metrics: cpu_pct, mem_pct, disk_pct, load1, temp_c, conntrack, if_rx_bps/if_tx_bps (label interface id),
gw_latency_ms/gw_loss_pct (label gateway id), dns_qps, dns_blocked_pct, fw_drops_ps.

## API (JSON, session cookie, header X-Argos: 1 on every write as CSRF guard)
    GET  /api/session                          {setup_needed, user|null, role, version}
    POST /api/setup                            {token, username, password, answers} only while there are no users; token printed by the installer
    POST /api/setup/preview {token, answers}   {ok, errors, config}
    POST /api/login {username,password,totp?}  POST /api/logout
    GET  /api/config                           {revision, config, pending: null|{revision, expires_at}, writable, writable_reason}
    POST /api/config/validate {config}         {ok, errors:[{path,message}], warnings:[finding]}   warnings: conflicts this change brings, advice only
    POST /api/config/apply {base_revision, config, comment}   409 if base_revision is stale; {revision, confirm_by}
    POST /api/config/confirm   POST /api/config/rollback
    GET  /api/revisions                        [{revision, ts, user, comment}]
    GET  /api/revisions/{n}                    {config}      POST /api/revisions/{n}/restore
    GET  /api/backup                           download       POST /api/backup/restore {file, passphrase, devices?}
    GET  /api/status                           {node, name, uptime_s, time, version, ha_role, peer, gateways, services:{unit:active|failed|inactive},
                                                interfaces:[{id,device,role,up,addresses,rx_bps,tx_bps}], cpu_pct, mem_pct, disk_pct, conntrack:{count,max},
                                                dns:{queries_24h,blocked_24h,domains_blocked}, fw:{drops_24h}, warnings:[text]}
    GET  /api/stream                           server-sent events: `status` every 2 s, `event`, `dns`, `fw` as they happen
    GET  /api/metrics/{name}?label&since&until&points      {points:[[ts,value]]}
    GET  /api/logs/{events|dns|fw}?q&status&client&rule&before&limit
    GET  /api/top/{domains|blocked|clients|fw_sources|fw_ports}?hours&limit   [{key,count}]
    GET  /api/rules/counters                   {rule_id:{packets,bytes}}
    GET  /api/dns/services                     [{id,name,category}]
    GET  /api/dns/lists                        [{id,entries,unused,updated,error}]   POST /api/dns/lists/update
    POST /api/dns/forget                       {domain}
    GET  /api/dns/check?domain&client          {status, reason, policy}
    GET  /api/dhcp/leases                      [{mac,address,hostname,expires,static}]
    GET  /api/system/devices                   [{device,mac,up,addresses}]  for the setup wizard
    POST /api/tools/{ping|traceroute|dns|connections} {target,...}   strict argument validation, no shell
    GET  /api/diagnosis                        {at, auto, items:[finding], areas, checked, skipped}   GET /api/diagnosis/history
    POST /api/diagnosis/run                    looks at everything now    POST /api/diagnosis/ignore {id, ignore}, /auto {on}
    POST /api/diagnosis/why {device, target, port?} or {redirect}   {ok, title, how, link, steps}
    GET  /api/diagnosis/report                 for support, administrators only, everything typed by a person hidden
    POST /api/ha/pair {address, token}         join an existing node      GET /api/ha/token   short-lived pairing token
    POST /api/ha/role {action: release|resume} planned switchover
    POST /ha/sync, GET /ha/state               peer to peer, HMAC-SHA256 with ha.secret + timestamp + nonce
Errors: {"error": {"code", "message"}} with message in pt-BR. Viewer role: GET only.

## First-run wizard (what changes from site to site)
`argos/wizard.py`: `build(answers) -> Config`, pure, one source for both front ends: the terminal
(`argos setup`, run by install.sh, prompts in pt-BR with detected defaults, also
`argos setup --answers FILE` for unattended installs) and the web wizard. Answers (JSON):

    {"site_name": "1o Oficio de Exemplo", "node": "a", "state": "SP", "class": 1,
     "filter": {"mode": "deny|allow", "exempt": ["192.168.0.10"]},
     "lan":  {"device": "eth2", "address": "192.168.0.2/24"},
     "wans": [{"device": "eth0", "mode": "dhcp|static|keep|pppoe", "address": "x/yy", "gateway": "x", "name": "Link 1", "monitor": "1.1.1.1"}, ...],
     "sync": {"device": "eth3", "address": "172.31.255.1/30"} | null,
     "dhcp": {"enabled": true, "start": "192.168.0.100", "end": "192.168.0.200"},
     "ha":   {"enabled": true, "lan_vip": "192.168.0.1/24", "peer_lan": "192.168.0.3/24", "peer_sync": "172.31.255.2/30",
              "wans": [{"vip": "x/yy"|null, "peer_address": "x/yy"|null}, ...]} | null}

`state`, `class` and `filter` are optional; without `filter`, mode is "deny" (only what is allowed). A pppoe link also takes
`pppoe_user` and `pppoe_password`. Defaults are derived so most answers are Enter: with LAN 192.168.0.1/24 as the network's gateway and HA on,
.1 is the virtual IP, .2 and .3 the nodes. The usual hardware is four ports: WAN1, WAN2, LAN and SYNC;
one WAN or no HA must work too. The wizard identifies ports by name, MAC, driver and link state, and can
blink a port (`ethtool -p`) when ethtool exists. Secure defaults: LAN may go out, nothing comes in, DNS filter on.
The second node answers only: node b, its LAN and SYNC device, address of node a, pairing code. Everything else
is copied from node a. WAN mode dhcp: Interface.mode "dhcp"; the gateway address "dhcp" means "from the lease".
No site data ever enters the public repository.

## High availability
Two nodes with the same document. keepalived runs every virtual IP in one sync group, so all
move together. conntrackd (FTFW over the sync link) mirrors connections, so open sessions
survive. Configuration: a confirmed apply is pushed to the peer; on reconnect the node with the
lower revision pulls the higher one; the same revision with a different hash is reported as a
conflict and never merged silently. Edits are accepted on the MASTER only while the peer is reachable.
Per-node files never travel: node.json, TLS keys, logs, metrics.

## Security
UI over TLS only (self-signed at install, replaceable). scrypt hashes, optional TOTP, login
throttling, HttpOnly SameSite=Strict cookie, strict CSP without inline script, no secrets in logs.
Subprocesses take argument lists, never a shell. Blocklists are data: only valid domains are kept,
with size and entry limits. The service runs with a reduced capability set.

## Language
Interface, messages and README in Brazilian Portuguese; code and comments in English.
