# Intrusion detection (ids): research notes

State on 2026-12-24: the module is written for Suricata 8 on Debian 13 (trixie-backports) and has unit tests only: it never
ran with Suricata. On Debian 12, used for tests, it is not offered, because no maintained Suricata package was found for it.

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
| Debian 13 (chosen) | trixie-backports had 8.0.8-1~bpo13+2, one version behind. Do not use the 7.0.10 of trixie itself: the tracker shows CVEs left open. |

In any of them: unprivileged user, `limit-noproc`, Landlock, systemd sandbox, Lua off, unused parsers off.
https://docs.suricata.io/en/latest/security.html https://docs.suricata.io/en/latest/configuration/landlock.html

## Rules (ET Open)
- Licence: BSD (SIDs 2000000 to 2799999) and GPLv2 (1 to 3464, 100000000 to 100000908). Each firewall downloads from
  the source; no copy in this repository. https://rules.emergingthreats.net/open/suricata-6.0/LICENSE
- The source asks for one download a day, never more than one an hour.
  https://rules.emergingthreats.net/OPEN_download_instructions.html
- On 2026-12-23 suricata-8.0.0 and suricata-7.0.3 listed the same files. The source's list of supported engines did not mention 8.
- The archive of that day: 53,291 active rules, 53,285 taken by our filter, unpacked and filtered in 3 s with 122 MB.

## To prove in a VM with Debian 13

`lab/test_ids.sh` covers this list, except the real qos module (it checks a class set by hand) and failover in detect mode. It has not run yet.
1. `suricata -T` accepts the generated file, and warns of no unknown key. Several keys come from the source's example file, read in part.
2. The unit starts with DynamicUser and only CAP_NET_ADMIN, opens the four queues and writes to /run/argos/ids.sock, also when
   the daemon starts later or restarts.
3. Detect: a test rule alerts and nothing is dropped, broken packets and bad checksums included.
4. Block: the same rule drops; `disabled_sids` releases it; what happens to connections already open.
5. Killed, frozen (SIGSTOP), out of memory, and while loading: traffic goes on and the panel says so. How long each takes, and how many
   packets are lost before the full queue lets the rest through.
6. The devices and qos chains still see the packets, with their marks and priority, after the queue.
7. Reload with tens of thousands of rules: no gap, a bad rule does not stop the others, and the peak of memory (two sets at once).
8. Failover with open connections, in both modes.
9. Memory and throughput with the real rules. The catalog's 700 MB was never measured.

## Not confirmed
The full list of open CVEs in Debian; why suricata left bookworm; official end dates of Debian 13; whether 8 builds on Debian 12. The 7.0.17 and 8.0.9 announcements, the Debian support pages and the
CVE tracker were read only as search excerpts.
