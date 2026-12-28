# VPN: situação em 24/12/2026

O código está completo e passou no teste em máquinas virtuais com Debian 13, menos a leitura do QR code. Ainda não foi ligado a um servidor de monitoramento real.

## O que está pronto

- WireGuard, servidor OpenVPN, OpenVPN como cliente (`openvpn_links`) e IPsec.
- Importação do arquivo `.ovpn` do monitoramento, feito no servidor como já se faz para o pfSense.
- Perfis para as pessoas, com QR code no WireGuard.
- A VPN só funciona no firewall que está com o IP virtual. O reserva não mantém nada ligado.
- Aviso no painel quando um cliente OpenVPN está conectado, mas o tráfego não volta.

| Arquivo | O que é |
|---|---|
| `argos/modules/vpn.py` | o módulo inteiro |
| `packaging/units/argos-openvpn@.service`, `argos-charon.service` | serviços; não habilitar, o módulo liga e desliga |
| `tests/test_vpn.py` | testes do módulo |
| `lab/test_vpn.sh`, `lab/vpn_node.py` | teste em três máquinas virtuais |

Os campos da configuração estão em `argos/model.py` (classe `Vpn`).

## O que já foi testado, num notebook

- Os testes do módulo passam.
- Interfaces, rotas e regras criadas e removidas num kernel de verdade, em rede isolada.
- OpenVPN 2.6.19 de verdade: conexão, ping, pessoa revogada recusada, certificado trocado recusado, cliente importado de um arquivo `.ovpn`, com `tls-crypt` e login.

## O que já foi testado em máquinas virtuais (Debian 13)

- WireGuard com celular e filial, OpenVPN para pessoas, três servidores OpenVPN remotos (sem compressão, LZO e LZ4 enviado pelo servidor) e IPsec, todos com tráfego.
- Troca planejada e queda de energia: tudo volta no outro firewall. WireGuard em cerca de 16 segundos, OpenVPN das pessoas em cerca de 10, o resto em menos de 1 depois disso.
- Era defeito: na troca planejada, o firewall que saía às vezes chamava o celular pelo próprio IP, e o celular não chegava ao outro. Falhou em 7 de 12 trocas. Corrigido: 6 de 6 voltaram em cerca de 16 segundos.
- Troca de link de internet, pessoa revogada, túnel derrubado que se refaz, nenhuma chave nos registros, AppArmor sem recusas.

## O que falta testar

- Leitura do QR code em máquina virtual. O desenho antigo deixava frestas entre os pontos e não era lido em alguns tamanhos. Corrigido e conferido fora da VM, com o mesmo leitor (zbar) e no Chrome; falta repetir na VM e num celular.
- Um arquivo `.ovpn` real, exportado para um cartório.
- O aviso de cliente sem tráfego com a espera real de um minuto (só tem teste unitário).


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

- O importador do pfSense precisa preencher `legacy_lzo` a partir do campo de compressão.

## VPN do monitoramento

Há dois jeitos, com o mesmo resultado: importar o arquivo ou preencher à mão os campos de `openvpn_links` (servidor, porta, protocolo, certificados, chave, chave TLS, usuário e senha, redes, resumo `auth`, cifra antiga `fallback_cipher`, compressão). `auth` precisa ser igual ao do servidor: no pfSense o padrão é SHA256, aqui é SHA1.

`POST /api/vpn/openvpn/import`, só para administrador:

| Campo | |
|---|---|
| `id` | nome curto da VPN: letras minúsculas e números, até 10 |
| `content` | o texto do arquivo, até 100 mil caracteres |
| `check` | `true` (padrão) só confere; `false` grava e aplica |
| `networks` | redes que vão pela VPN, como `["10.9.9.0/24"]` |
| `gateway`, `username`, `password`, `description`, `base_revision` | opcionais |

A resposta traz `id`, `replaces`, `server`, `port`, `protocol`, `networks`, `file_networks`, `gateway`, `legacy_lzo`, `tls_key`, `certificate` (nome), `valid_until`, `needs_login` e `notes`. Com `check=true` vem também `errors`; com `check=false`, `revision` e `confirm_by`, para confirmar em 60 segundos como em qualquer alteração. Arquivo recusado: código 422, com o motivo.

- A chave e os certificados nunca voltam na resposta, nem aparecem em mensagens de erro.
- Com o mesmo `id`, a VPN é renovada: redes, link, usuário e senha que não forem enviados ficam como estavam.
- O arquivo precisa ter os certificados dentro dele (no pfSense, "Inline Configurations").
- Só opções conhecidas são aceitas. As que executam programas ou leem outros arquivos fazem o arquivo ser recusado.
- Rotas enviadas pelo servidor são ignoradas. As do arquivo só aparecem em `file_networks`; para usá-las, envie em `networks`. A internet inteira e a rede do cartório são recusadas.

## Compressão no OpenVPN como cliente

| Servidor | `legacy_lzo` |
|---|---|
| sem compressão, ou que envia a opção ao cliente | `false` |
| LZO ligado sem enviar a opção | `true` |
| LZ4 ligado sem enviar a opção | não funciona; mudar no servidor |

Com `true` num servidor sem compressão, a VPN conecta e não passa tráfego.
