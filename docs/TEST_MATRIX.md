# Final test matrix (integrator, two VMs plus client and isp)
| # | situation | passes when |
| --- | --- | --- |
| 1 | clean install from the link on plain Debian 13, with the site's questions | panel answers, LAN browses, nothing open on the WAN |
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
| 16 | restricted group: allowed name, refused name, direct access by address, scam page inside an allowed domain, exempt computer; across a failover | only what is allowed opens, and it stays open |
| 17 | load: 100k connections, 200k blocked domains, 2k log lines/s | figures recorded, no loss of service |
| 18 | hostile input: API without session, viewer writing, CSRF, injection, WAN port scan | all refused |
| 19 | disk full, clock wrong, DNS upstream down | degraded with a clear warning, traffic flows |
| 20 | uninstall | Debian's network returns |
| 21 | an update that fails its health check and changes an AppArmor profile | files and loaded profiles go back, DNS answers |
| 22 | the real feeds module fills the lists used by a normal and a negated rule, then updates them live | both rules follow the list |
| 23 | a real PPPoE link; automatic IPv6 with a delegated prefix, prefix change | traffic flows and fails over; nothing enters from outside |
| 24 | rows older than `sites_days`, `log_retention_days` and `audit_retention_days`, with a flood of other rows | the client leaves the DNS log, old rows go, audit stays |
| 25 | devices with the real firewall and qos: block, pause, quota, speed limit in both directions, across a failover | holds on both nodes, usage is not counted twice |
| 26 | intrusion detection: a known attack in detect and in block mode, Suricata stopped, rules updated, failover | event logged; blocked; traffic goes on with a warning; both nodes the same |
| 27 | VPN: a phone (WireGuard and OpenVPN), office to office (IPsec), a link imported from a client file, outbound NAT on vpn_<id> | traffic flows, returns after a WAN failover and a node switch; the far side sees the right address |
| 28 | memory: every module on, 200k blocked domains and a list of 100k networks, updated live, with 512 MB, 1 GB and 2 GB | peak recorded; sets the minimum and the advised size in the README |
| 29 | guest portal: before and after sign-in, code expired, failover | only signed-in guests browse, and stay signed in |
| 30 | the notary profile on a real browser list: gov, CRC, banks allowed; ports 8085 and 8443 out, never in | opens; the rest is refused |
