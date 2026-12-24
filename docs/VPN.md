# VPN: left for a later version

This version refuses the packages `wireguard`, `openvpn` and `ipsec` (`NOT_YET` in argos/model.py). Without them no VPN interface exists, no port
opens and nothing is installed, even from a restored backup. The rest of ARGOS already knows about VPNs, and that code stays tested.

## What is ready
- Branch `mod/vpn` (ded9087): `argos/modules/vpn.py`, `tests/test_vpn.py`, `lab/test_vpn.sh`, `lab/vpn_node.py` and two units in packaging/units/.
  WireGuard, OpenVPN server and client, IPsec IKEv2, profiles and QR codes. Unit tests pass. **It never ran in a VM.**
- Settings and checks: `Vpn` in argos/model.py. Contract: "Monitoring", "Second stage" and "Marks" in docs/INTERFACES.md.
- Firewall: rules, NAT and MSS for `vpn_<id>` interfaces. Its lab test ran with rules, not with a real tunnel.

## To finish it
1. Merge `mod/vpn`. The engine finds the module by its name, between dhcp and ids.
2. Take the three names out of `NOT_YET`, and `tests/conftest.py` with it.
3. Run `lab/lab.py turn vpn lab/test_vpn.sh vpn` and fix what appears. Check that it does not clash with the rest: `ip rule` 1401 to 1499,
   routes with proto 242, devices wg_, ov_, oc_ and xf_.
4. Write the panel page (`web/js/pages/vpn.js`): there is none.
5. Prove: a phone and an office-to-office link across a failover, an outgoing OpenVPN link after a WAN failover, and outbound NAT on `vpn_<id>`.
