## Parity: 71.5 / 100

features 71.5  (97 counted, must-haves 47 of 74 done)

Not shippable yet: 27 must-have features are not done.

## By area, weakest first
- core                           0.0  (4 features)
- dhcp                          21.4  (4 features)
- vpn                           46.2  (5 features)
- services                      46.9  (12 features)
- logs                          50.0  (4 features)
- qos                           50.0  (2 features)
- ids                           50.0  (1 features)
- portal                        50.0  (1 features)
- routing                       50.0  (1 features)
- network                       70.0  (5 features)
- wan                           70.6  (7 features)
- firewall                      72.2  (10 features)
- dns                           84.2  (22 features)
- nat                          100.0  (3 features)
- ha                           100.0  (3 features)
- metrics                      100.0  (1 features)
- dashboard                    100.0  (1 features)
- system                       100.0  (6 features)
- install                      100.0  (1 features)
- tools                        100.0  (4 features)

## Missing, in build order
- [must] dhcp: DHCP server with reservations, partial  (module dns; built, VM test on Debian 13 pending)
- [must] firewall: Aliases fed from a URL, partial  (module feeds; built, VM test on Debian 13 pending)
- [must] firewall: Block by country and address reputation lists, partial  (module feeds; built, VM test on Debian 13 pending)
- [must] firewall: UPnP and NAT-PMP, partial  (module extras; built, VM test on Debian 13 pending)
- [must] ids: Intrusion detection, partial  (module ids; built, VM test on Debian 13 pending)
- [must] logs: Remote syslog, partial  (module logs; built, VM test on Debian 13 pending)
- [must] network: IGMP proxy, partial  (module extras; built, VM test on Debian 13 pending)
- [must] network: IPv6 automatic address and delegated prefix, partial  (module wan; contract in INTERFACES.md; built, VM test on Debian 13 pending)
- [must] network: IPv6 router advertisements, partial  (module wan; built, VM test on Debian 13 pending)
- [must] portal: Captive portal, partial  (module portal; built, VM test on Debian 13 pending)
- [must] qos: Limits per client, partial  (module qos; built, VM test on Debian 13 pending)
- [must] qos: Traffic shaping, partial  (module qos; built, VM test on Debian 13 pending)
- [must] routing: Dynamic routing OSPF and BGP, partial  (module extras; built, VM test on Debian 13 pending)
- [must] services: Alerts by e-mail and Telegram and daily report, partial  (module services; built, VM test on Debian 13 pending)
- [must] services: Certificates from Let's Encrypt, partial  (module services; built, VM test on Debian 13 pending)
- [must] services: Discovery between networks (mDNS), partial  (module services; built, VM test on Debian 13 pending)
- [must] services: Dynamic DNS, partial  (module services; built, VM test on Debian 13 pending)
- [must] services: Inbound load balancer, partial  (module services; built, VM test on Debian 13 pending)
- [must] services: LLDP, partial  (module services; built, VM test on Debian 13 pending)
- [must] services: RADIUS server, partial  (module extras; built, VM test on Debian 13 pending)
- [must] services: SNMP, partial  (module services; built, VM test on Debian 13 pending)
- [must] services: Time server, partial  (module services; built, VM test on Debian 13 pending)
- [must] services: UPS, partial  (module services; built, VM test on Debian 13 pending)
- [must] vpn: OpenVPN and IPsec, partial  (module vpn; built, VM test on Debian 13 pending)
- [must] vpn: Site-to-site VPN with other brands, partial  (module vpn; built, VM test on Debian 13 pending)
- [must] vpn: VPN profiles with QR code, partial  (module vpn; built, VM test on Debian 13 pending)
- [must] vpn: WireGuard VPN, partial  (module vpn; built, VM test on Debian 13 pending)
- [should] core: Restart and power off from the panel, no  (pfSense Diagnostics; proposed for this version)
- [should] dhcp: Extra DHCP options and network boot, no  (pfSense; IP phones and PXE; proposed for this version)
- [should] dns: DNS rebinding protection, no  (pfSense; refuse public names that answer with an inside address, with exceptions; proposed for this version)
- [should] dns: Own TXT MX and SRV records, no  (today A AAAA and CNAME; proposed for this version)
- [should] dns: Pause all filtering for some minutes, no  (AdGuard Home and Pi-hole; today only a device's internet can be paused; proposed for this version)
- [should] firewall: Alias by host name, no  (pfSense resolves names in aliases; today only addresses, countries and URL lists; proposed for this version)
- [should] logs: Export records to a file, no  (CSV; proposed for this version)
- [should] wan: Change the MAC address of a card, no  (pfSense; some providers tie the line to a MAC; proposed for this version)
- [should] wan: LACP and other bond modes, no  (today only active-backup; proposed for this version)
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
