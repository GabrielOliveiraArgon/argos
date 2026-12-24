# VPN: situação em 24/12/2026

Trabalho parado de propósito, para ser retomado depois. O código está completo, mas **nunca rodou em máquina virtual nem em Debian 12**. Não use em produção antes do teste descrito abaixo.

## O que está pronto

- WireGuard, servidor OpenVPN, OpenVPN como cliente (`openvpn_links`) e IPsec.
- Perfis para as pessoas, com QR code no WireGuard.
- A VPN só funciona no firewall que está com o IP virtual. O reserva não mantém nada ligado.
- Aviso no painel quando um cliente OpenVPN está conectado, mas o tráfego não volta.

| Arquivo | O que é |
|---|---|
| `argos/modules/vpn.py` | o módulo inteiro |
| `packaging/units/argos-openvpn@.service`, `argos-charon.service` | serviços; não habilitar, o módulo liga e desliga |
| `tests/test_vpn.py` | 30 testes |
| `lab/test_vpn.sh`, `lab/vpn_node.py` | teste em três máquinas virtuais |

Os campos da configuração estão em `argos/model.py` (classe `Vpn`).

## O que já foi testado, num notebook

- Os 30 testes do módulo passam.
- Interfaces, rotas e regras criadas e removidas num kernel de verdade, em rede isolada.
- OpenVPN 2.6.19 de verdade: conexão, ping, pessoa revogada recusada, certificado trocado recusado, cliente com `tls_crypt` e login.

## O que falta testar

- WireGuard com tráfego.
- IPsec inteiro.
- Os serviços sob o systemd e o AppArmor do Debian 12.
- Troca entre os dois firewalls, planejada e por queda de energia.
- Leitura do QR code.
- O aviso de cliente sem tráfego com a espera real de um minuto (só tem teste unitário).

O `lab/test_vpn.sh` cobre todos, menos o último. O próprio roteiro também nunca rodou: uma falha pode ser dele, e não do módulo.

## Como rodar

Testes do módulo, sem máquina virtual:

```bash
python3 -m pytest tests/test_vpn.py
```

Teste completo, com VirtualBox e a imagem base do laboratório já criada:

```bash
ARGOS_LAB_DIR=PASTA_DO_LAB ARGOS_LAB_LIMIT=1800 python3 lab/lab.py turn vpn lab/test_vpn.sh vpn
```

Ele espera a vez na fila, cria as máquinas `argoslab-vpn-*`, mostra `PASS` ou `FAIL` por item e termina com `ALL PASS` se tudo passou. No fim da vez, as máquinas `argoslab-vpn-*` são apagadas, mesmo com `KEEP=1`. Elas precisam de internet para instalar os pacotes.

## Pendências fora deste módulo

- O pacote `wireguard` precisa instalar também o `qrencode`; sem ele não há QR code.
- O importador do pfSense precisa preencher `legacy_lzo` a partir do campo de compressão.

## Compressão no OpenVPN como cliente

| Servidor | `legacy_lzo` |
|---|---|
| sem compressão, ou que envia a opção ao cliente | `false` |
| LZO ligado sem enviar a opção | `true` |
| LZ4 ligado sem enviar a opção | não funciona; mudar no servidor |

Com `true` num servidor sem compressão, a VPN conecta e não passa tráfego.
