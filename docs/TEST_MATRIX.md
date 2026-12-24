# Final test matrix (integrator, two VMs plus client and isp)
| # | situation | passes when |
| --- | --- | --- |
| 1 | clean install from the link on plain Debian 12, with the site's questions | panel answers, LAN browses, nothing open on the WAN |
| 2 | second node joins by code | same revision and hash, virtual IP answers |
| 3 | block a port, a site, a service, a country; allow it again | proved from the client |
| 4 | port forward, 1:1, reflection | proved from the isp side and from inside |
| 5 | WAN1 cable off; WAN1 with loss only; back | traffic moves and returns, times measured, event logged |
| 6 | MASTER power off during a TCP transfer; it returns | the transfer goes on, no conflict |
| 7 | SYNC cable cut; both alive | one MASTER only, no divergent configuration afterwards |
| 8 | both WANs down on the MASTER | the other node takes over |
| 9 | power cut of both at once | both return, filter loaded before the network |
| 10 | daemon killed | rules, DNS and virtual IP stay |
| 11 | invalid configuration; valid one that cuts the panel | refused; rolled back in 60 s |
| 12 | encrypted backup restored on a clean machine; wrong passphrase | identical document; refused |
| 13 | update: good, unsigned, tampered, broken release; pair | installed; refused; refused; rolled back; one node at a time |
| 14 | update keeps configuration, logs, users, packages | identical before and after |
| 15 | package install, removal, peer without it | works, keeps settings, peer catches up |
| 16 | VPN: device and site to site, across a failover | traffic flows, returns after failover |
| 17 | load: 100k connections, 200k blocked domains, 2k log lines/s | figures recorded, no loss of service |
| 18 | hostile input: API without session, viewer writing, CSRF, injection, WAN port scan | all refused |
| 19 | disk full, clock wrong, DNS upstream down | degraded with a clear warning, traffic flows |
| 20 | uninstall | Debian's network returns |
| 21 | an update that fails its health check and changes an AppArmor profile | files and loaded profiles go back, DNS answers |
| 22 | the real feeds module fills the lists used by a normal and a negated rule, then updates them live | both rules follow the list |
| 23 | outbound NAT on vpn_<id> through a real tunnel; a real PPPoE link | the far side sees the right address; traffic flows and fails over |
| 24 | rows older than `sites_days`, `log_retention_days` and `audit_retention_days`, with a flood of other rows | the client leaves the DNS log, old rows go, audit stays |
