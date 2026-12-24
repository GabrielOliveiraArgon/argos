# Recon map: pfSense + AdGuard Home + Pi-hole (web, Linux/FreeBSD appliances)

Scope: the gateway, the DNS filter and high availability. For: notary offices, on Debian 13. Date: 2026-12-23
Public documentation only. No source code, artwork or text of the originals was used.

## Sources
| # | source | URL |
| --- | --- | --- |
| 1 | pfSense docs, contents | https://docs.netgate.com/pfsense/en/latest/ |
| 2 | pfSense docs, high availability | https://docs.netgate.com/pfsense/en/latest/highavailability/index.html |
| 3 | AdGuard Home README | https://github.com/AdguardTeam/AdGuardHome |
| 4 | Pi-hole README | https://github.com/pi-hole/pi-hole |
| 5 | pfSense packages | https://docs.netgate.com/pfsense/en/latest/packages/list.html |
| 6 | AdGuard Home settings | https://github.com/AdguardTeam/AdGuardHome/wiki/Configuration |
| 7 | Pi-hole settings | https://docs.pi-hole.net/ftldns/configfile/ |

## Core loop
See what the network is doing, block or allow something in a few clicks, and trust that the
connection stays up when a link or a machine fails.

## Screens (ARGOS)
| ID | screen | purpose |
| --- | --- | --- |
| S01 | Entrar / primeiro acesso | login, first administrator, setup wizard |
| S02 | Painel | live health, traffic, links, HA, DNS, top blocks |
| S03 | Regras | ordered rules, quick "block a port", counters |
| S04 | NAT | port forwards and outbound |
| S05 | Aliases | reusable address and port groups |
| S06 | Sites e DNS | lists, policies by client group, services, own records, check a domain |
| S07 | Links | gateways, tiers, latency and loss |
| S08 | Alta disponibilidade | nodes, virtual IPs, sync state, switchover, pairing |
| S09 | Rede e DHCP | interfaces, routes, scopes, leases, reservations |
| S10 | Registros | firewall, DNS and system events, live |
| S11 | Métricas | history charts |
| S12 | Sistema | users, backup, revisions, tools, settings |

## Flows
F01 Block a port: S03, "Bloquear porta", port and network, apply, confirm
F02 Block a site: S06, type the domain, apply. Edge: device with its own encrypted DNS
F03 Add a second firewall: S08 token on A, join on B. Edge: wrong token, clocks apart, conflict
F04 Node dies: B takes the virtual IPs, open connections survive, A returns and re-syncs
F05 Link dies: traffic moves to the next tier, event logged, returns when stable
F06 Bad change: connection to the UI lost, not confirmed in 60 s, rolled back
F07 "Why is this blocked?": S10 row, matching rule or list, allow from there

## Not cloned
The products' names, logos, layouts, text and curated lists. Paid feeds. FreeBSD-only parts.
Size: XL. First release is the must rows of features.csv.
