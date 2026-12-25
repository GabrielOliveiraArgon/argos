## Parity: 94.5 / 100

features 94.5  (97 counted, must-haves 74 of 74 done)

## By area, weakest first
- core                          40.0  (4 features)
- dhcp                          71.4  (4 features)
- logs                          88.9  (4 features)
- vpn                           92.3  (5 features)
- services                      93.8  (12 features)
- wan                           94.1  (7 features)
- dns                           94.7  (22 features)
- firewall                      96.3  (10 features)
- nat                          100.0  (3 features)
- ha                           100.0  (3 features)
- metrics                      100.0  (1 features)
- dashboard                    100.0  (1 features)
- system                       100.0  (6 features)
- install                      100.0  (1 features)
- tools                        100.0  (4 features)
- network                      100.0  (5 features)
- qos                          100.0  (2 features)
- ids                          100.0  (1 features)
- portal                       100.0  (1 features)
- routing                      100.0  (1 features)

## Missing, in build order
- [could] core: Own certificate for the panel, no  (today self-signed or Let's Encrypt; for later)
- [could] core: Permissions page by page, no  (today administrator and viewer; for later)
- [could] core: iperf server, no  (for later)
- [could] dhcp: DHCP only for known devices, no  (device approval already holds unknown devices; for later)
- [could] dhcp: DHCP relay, no  (needs a separate DHCP server; for later)
- [could] dns: DNS rate limit per client, no  (AdGuard Home and Pi-hole; for later)
- [could] dns: Subscribed allowlists, no  (AdGuard Home; today allowed names are typed or pasted; for later)
- [could] dns: Upstream DNS per client, no  (AdGuard Home; forwarding by domain exists; for later)
- [could] firewall: IPv6 prefix translation (NPt), no  (for later)
- [could] logs: Traffic flows export and ntopng, no  (use per device exists; for later)
- [could] services: SIP proxy, TFTP server, stunnel, Tinc, no  (rare in an office; for later)
- [could] services: Zabbix agent, no  (NRPE, SNMP and Prometheus exist; for later)
- [could] vpn: GRE and GIF tunnels, no  (WireGuard and IPsec cover it; for later)
- [could] wan: QinQ, no  (operators' networks; for later)

## Left out on purpose (not scored)
- L2TP VPN: weak and obsolete; WireGuard, OpenVPN and IPsec cover it
- Web proxy (Squid): pfSense itself deprecated it for unfixed security holes
- Regex DNS blocking: the resolver has no regex; domain with subdomains and services cover it
- DNSCrypt upstream: DNS over TLS does the same job
- Built-in access point: needs Wi-Fi hardware to test; use access points
- Cellular modem: needs the modem to test; a 4G router on a WAN port works
- Front panel display (LCDproc): hardware of specific appliances
- Arbitrary third-party packages: closed catalog, for safety
- FTP proxy: passive FTP works without it; active FTP and FTP servers need their own rules
- Vendor cloud wizards and firmware: belong to Netgate hardware and services

## Yours, not in the original (not scored)
- Automatic rollback of unconfirmed changes
