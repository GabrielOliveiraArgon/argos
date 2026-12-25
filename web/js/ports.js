// Protocols a rule accepts, and the services people know by name. A service is only a shortcut: the rule keeps protocol and ports.
export const PROTO = { any: "Qualquer", tcp: "TCP", udp: "UDP", tcp_udp: "TCP e UDP", icmp: "Ping (ICMP)", gre: "GRE", esp: "ESP (IPsec)", ah: "AH (IPsec)", igmp: "IGMP (multicast)", ospf: "OSPF", vrrp: "VRRP", sctp: "SCTP" };
const NAMED = { 2: "igmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 51: "ah", 89: "ospf", 112: "vrrp", 132: "sctp" };   // the server stores these by name
export const protoName = (p) => PROTO[p] || `Protocolo ${p}`;

// HTTPS takes UDP too: browsers use it for the same sites (HTTP/3).
const GROUPS = {
  "Navegação": [["web", "Sites (HTTP e HTTPS)", "tcp_udp", "80 443"], ["https", "HTTPS", "tcp_udp", "443"], ["http", "HTTP", "tcp", "80"], ["dns", "DNS", "tcp_udp", "53"], ["dot", "DNS criptografado (DoT)", "tcp_udp", "853"], ["proxy", "Proxy", "tcp", "3128 8080"]],
  "Acesso remoto": [["rdp", "Área de trabalho remota (RDP)", "tcp_udp", "3389"], ["ssh", "SSH e SFTP", "tcp", "22"], ["anydesk", "AnyDesk", "tcp", "6568 7070"], ["teamviewer", "TeamViewer", "tcp_udp", "5938"], ["vnc", "VNC", "tcp", "5900-5910"], ["telnet", "Telnet", "tcp", "23"], ["winbox", "MikroTik Winbox", "tcp", "8291"]],
  "E-mail": [["smtp", "Enviar e-mail (SMTP)", "tcp", "25 465 587"], ["imap", "Receber e-mail (IMAP)", "tcp", "143 993"], ["pop3", "Receber e-mail (POP3)", "tcp", "110 995"]],
  "Arquivos e impressão": [["smb", "Pastas do Windows (SMB)", "tcp", "139 445"], ["ftp", "FTP", "tcp", "21"], ["print", "Impressoras", "tcp", "515 631 9100"], ["nfs", "NFS", "tcp_udp", "2049"]],
  "Bancos de dados": [["mssql", "SQL Server", "tcp", "1433"], ["mysql", "MySQL e MariaDB", "tcp", "3306"], ["postgres", "PostgreSQL", "tcp", "5432"], ["oracle", "Oracle", "tcp", "1521"], ["firebird", "Firebird", "tcp", "3050"]],
  "VPN": [["openvpn", "OpenVPN", "udp", "1194"], ["wireguard", "WireGuard", "udp", "51820"], ["ike", "IPsec (IKE e NAT-T)", "udp", "500 4500"], ["l2tp", "L2TP", "udp", "1701"], ["pptp", "PPTP", "tcp", "1723"]],
  "Voz, câmeras e rede": [["sip", "Telefonia (SIP)", "tcp_udp", "5060-5061"], ["rtsp", "Câmeras (RTSP)", "tcp_udp", "554"], ["ntp", "Hora certa (NTP)", "udp", "123"], ["snmp", "SNMP", "udp", "161-162"], ["syslog", "Syslog", "udp", "514"], ["ldap", "LDAP e LDAPS", "tcp_udp", "389 636"], ["kerberos", "Kerberos", "tcp_udp", "88"]],
};
export const SERVICES = Object.fromEntries(Object.values(GROUPS).flat().map(([id, name, protocol, ports]) => [id, { id, name, protocol, ports: ports.split(" ") }]));
export const serviceOpts = () => Object.entries(GROUPS).flatMap(([g, list]) => list.map(([id, name, , ports]) => [id, `${name}: ${ports.replace(/ /g, ", ")}`, g]));

const same = (a, b) => [...a].sort().join() === [...b].sort().join();
/** The service a rule stands for, when it has nothing besides that service's protocol and ports. */
export function serviceOf(r) {
  const d = r.destination || {}, extra = d.port_aliases?.length || r.source?.ports?.length || r.source?.port_aliases?.length;
  return extra ? null : Object.values(SERVICES).find((s) => s.protocol === r.protocol && same(s.ports, d.ports || [])) || null;
}

const chosen = (v) => (v.service !== "custom" ? v.service : v.protocol === "number" ? NAMED[v.number] || String(v.number) : v.protocol);
const withPorts = (p) => ["tcp", "udp", "tcp_udp", "sctp"].includes(p);
/** May the person type ports with this choice? */
export const asksPorts = (v) => v.service === "custom" && withPorts(chosen(v));

/** Service, then protocol by name or number. The ports are the caller's, with `service === "custom"`. */
export const serviceFields = () => [
  { k: "service", label: "Serviço", type: "select", opts: [["any", "Qualquer serviço"], ["custom", "Personalizado: escolher protocolo e porta"], ["icmp", "Ping (ICMP)"], ...serviceOpts()] },
  { k: "protocol", label: "Protocolo", type: "select", opts: [...Object.entries(PROTO).filter(([k]) => k !== "any"), ["number", "Outro, pelo número"]], if: (v) => v.service === "custom" },
  { k: "number", label: "Número do protocolo", type: "number", min: 0, max: 255, req: true, ph: "47", if: (v) => v.service === "custom" && v.protocol === "number", help: "É o número do protocolo IP, não o da porta." },
];
/** What the fields above start with for this rule. */
export function serviceValue(r) {
  const plain = !r.source?.ports?.length && !r.source?.port_aliases?.length;
  if (plain && ["any", "icmp"].includes(r.protocol)) return { service: r.protocol, protocol: "tcp" };
  const known = serviceOf(r); if (known) return { service: known.id };
  return { service: "custom", ...(!PROTO[r.protocol] && { protocol: "number", number: Number(r.protocol) }) };
}
/** Back to what the rule stores. */
export function withService(v) {
  const s = SERVICES[v.service];
  if (s) return { ...v, protocol: s.protocol, destination: { ...v.destination, ports: s.ports, port_aliases: [] }, source: { ...v.source, ports: [], port_aliases: [] } };
  const protocol = chosen(v);
  return { ...v, protocol, source: { ...v.source, ...(!withPorts(protocol) && { port_aliases: [] }) } };
}
