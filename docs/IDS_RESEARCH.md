# Intrusion detection (ids): research notes

State on 2026-12-24: not written. ARGOS stays on Debian 12, and there intrusion detection is not offered,
because no maintained Suricata package was found for it. Only research was done: no code, nothing tested.

## Why not on Debian 12
- Suricata reads hostile traffic, so it needs security fixes. Debian 12 itself has no package; bookworm-backports has 7.0.10-1~bpo12+1.
- Series 7 is over: 7.0.17 (July 2026) is the last one and OISF says to move to 8.
  https://suricata.io/2026/07/09/suricata-8-0-6-and-7-0-17-released/
- Regular and backports support for Debian 12 ended in July 2026; LTS runs until 2028-06-30.
  https://www.debian.org/News/2026/20260712.en.html https://debian.org/News/2026/2026071102
- 8.0.7 fixed 67 vulnerabilities and 8.0.9 (2026-12-15) fixed 33. What we read does not say which ones reach series 7.
  https://www.openwall.com/lists/oss-security/2026/09/19/1 https://suricata.io/2026/12/15/suricata-8-0-9-released/

## Ways to have it
| way | finding |
| --- | --- |
| OISF repository | None found for Debian; its documentation shows a PPA for Ubuntu only. https://docs.suricata.io/en/latest/install/debian.html |
| our own signed package of 8 | Rebuild, test and sign at every fix: four versions from July to December 2026. 8.0 needs Rust 1.75 (a forum reply says 1.80); bookworm's rustc is 1.63. rustc-web is newer, not tried. |
| Snort | No exact-name package in Debian 12 or 13; Snort 3 is offered as source only. https://www.snort.org/downloads |
| Debian 13 (was the recommendation) | trixie-backports had 8.0.8-1~bpo13+2, one version behind. Do not use the 7.0.10 of trixie itself: the tracker shows CVEs left open. |

In any of them: unprivileged user, `limit-noproc`, Landlock, systemd sandbox, Lua off, unused parsers off.
https://docs.suricata.io/en/latest/security.html https://docs.suricata.io/en/latest/configuration/landlock.html

## Rules (ET Open)
- Licence: BSD (SIDs 2000000 to 2799999) and GPLv2 (1 to 3464, 100000000 to 100000908). Each firewall downloads from
  the source; no copy in this repository. https://rules.emergingthreats.net/open/suricata-6.0/LICENSE
- The source asks for one download a day, never more than one an hour.
  https://rules.emergingthreats.net/OPEN_download_instructions.html
- The default of `ids.rule_urls` seen in model.py is for Suricata 6. The right address for 8 was not checked.

## For whoever writes the module
- The contract asks for two modes, detect and block; if Suricata stops, traffic goes on and a warning shows (`queue ... bypass`).
- With NFQUEUE in `accept` mode an accepted packet is not seen by the later rules of that hook, by the iptables wording of the
  documentation. How it behaves with several nft chains must be tried before choosing the hook priority: firewall forwards at
  `filter`, devices at `filter - 10` and `filter + 10`, qos at `filter + 20`.
- Suricata's nfq `repeat` mode sets a packet mark: it must stay clear of ARGOS's marks (0xfff, 0xf00000, 0x10000+n).
- Midstream pickup needs a decision: after a failover the new node sees connections already open, and must not drop them.

## Not confirmed
The full list of open CVEs in Debian; why suricata left bookworm; official end dates of Debian 13; whether 8 builds on Debian 12;
memory use (the catalog's 700 MB was never measured). The 7.0.17 and 8.0.9 announcements, the Debian support pages and the
CVE tracker were read only as search excerpts.
