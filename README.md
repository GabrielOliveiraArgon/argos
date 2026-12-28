# ARGOS

Firewall, filtro de sites e alta disponibilidade para Debian 13, com painel web.

## Instalar

Em um Debian 13 com pelo menos duas placas de rede e 1 GB de memória, ou 2 GB para usar a detecção de invasões ou com área de trabalho (de preferência sem área de trabalho; se houver, o ARGOS assume a rede no lugar do NetworkManager):

```bash
curl -fsSL https://raw.githubusercontent.com/GabrielOliveiraArgon/argos/main/install.sh | sudo bash
```

Um Debian recém-instalado pode não ter `curl` nem `sudo`. Nesse caso, entre como root (`su -`) e rode:

```bash
apt update && apt install -y curl
curl -fsSL https://raw.githubusercontent.com/GabrielOliveiraArgon/argos/main/install.sh | bash
```

O instalador baixa tudo, faz algumas perguntas e coloca o firewall no ar. Enter aceita o valor
sugerido. Ele pergunta:

- se esta máquina é o firewall 1 ou vai se juntar a outro que já funciona;
- o nome, o estado e a classe do cartório no CNJ (quem não souber a classe pode pular);
- qual placa é WAN1, WAN2, LAN e SYNC (digite `p1` para a luz da placa 1 piscar);
- se cada link de internet tem IP automático, fixo ou PPPoE;
- o IP que os computadores usam como gateway;
- se vai existir um segundo firewall e os IPs próprios de cada um;
- se o ARGOS distribui IP (DHCP) e a faixa;
- se os sites ficam todos bloqueados, menos os liberados, ou o contrário, e quais IPs ficam sem filtro;
- o usuário e a senha do painel.

Nada é aplicado antes da confirmação no resumo. No fim aparece o endereço do painel, por exemplo
`https://192.168.0.1:8443`.

Instale pelo console da máquina. Depois da instalação, painel e SSH só respondem pela LAN e pela SYNC:
uma conexão SSH feita pela internet cai.

## Segundo firewall

1. No painel do firewall 1, abra **Alta disponibilidade** e gere o código de pareamento.
2. Rode a mesma linha na segunda máquina e responda `2` na primeira pergunta.
3. Informe a placa SYNC, os IPs e o código. O resto vem do firewall 1.

Use os mesmos passos para trocar um firewall que queimou: o código sai do que ficou no ar.
As placas precisam ter os mesmos nomes nas duas máquinas.

No switch, configure as portas da LAN dos dois firewalls como edge (portfast). Sem isso, a porta pode ficar
cerca de 30 segundos sem passar tráfego ao ligar, e o firewall que volta pode assumir o comando sem ouvir o
outro, derrubando conexões.

## Atualizar

O ARGOS se atualiza sozinho quando sai uma versão nova; dá para desligar isso no painel. Para procurar na
hora, rode de novo a linha de instalação. Só entram versões com a assinatura conferida. A configuração e os
registros não são alterados e, se a versão nova não responder, a anterior volta sozinha.

## Remover

```bash
curl -fsSL https://raw.githubusercontent.com/GabrielOliveiraArgon/argos/main/install.sh | sudo bash -s -- --uninstall
```

A configuração fica em `/etc/argos`. Para apagar tudo, acrescente `--purge`. Sem o ARGOS a máquina fica
sem firewall.

## Instalar sem perguntas

```bash
sudo bash install.sh --answers respostas.json
```

O formato das respostas está em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Para criar o usuário,
acrescente `"admin": {"username": "admin", "password": "..."}`; sem senha, o instalador cria uma e
mostra na tela. Apague o arquivo depois. Para instalar de uma pasta ou de um `.tar.gz`, use
`--source CAMINHO`.

## Entrar com o usuário do diretório (LDAP ou Active Directory)

- A autoridade certificadora do servidor precisa estar instalada no Debian e ter o campo "key usage". Sem ele a
  conexão é recusada, e o motivo aparece só em `journalctl -u argos`.
- Grupo dentro de grupo não conta: o usuário precisa estar direto no grupo.
- Mudança de perfil no diretório vale no próximo login, em até 4 horas.
- Conta de diretório não usa o código do autenticador.

## Se algo der errado

| Sintoma | O que fazer |
| --- | --- |
| Painel não abre | `systemctl status argos` e `journalctl -u argos` |
| Uma mudança travou o acesso | Espere 60 segundos (5 minutos se o IP do painel mudou): sem confirmação, ela é desfeita |
| Voltar à configuração anterior | `sudo argos rollback` |
| O link aparece caído, mas funciona | O endereço monitorado precisa responder a ping. Troque-o no painel; use um diferente para cada link |
| Esqueci a senha | `sudo argos passwd USUARIO` |

As regras continuam valendo mesmo com o serviço parado e entram antes da rede quando a máquina liga.
Se o arquivo de regras estiver corrompido, o ARGOS bloqueia tudo.

## Limites conhecidos

- Memória: com a configuração básica, 100 mil conexões e 200 mil sites bloqueados, o firewall usou cerca de
  640 MB em uma máquina virtual. Os pacotes opcionais somam a isso. A detecção de intrusão chegou a 854 MB ao recarregar
  as regras: ela só liga em um firewall com 2 GB ou mais, e 4 GB são recomendados.
- Listas de bloqueio que não cabem na memória ficam de fora, com um aviso no painel. Cabem cerca de 230 mil sites com
  1 GB, 750 mil com 2 GB e 390 mil com 2 GB e a detecção de intrusão ligada. As listas de golpes entram primeiro.
- Velocidade com a detecção de intrusão, em uma máquina virtual de 1 processador: 104 Mbit/s, contra 123 sem ela.
- Quando um firewall cai, um site aberto pela primeira vez nos últimos segundos pode precisar de uma nova tentativa.
- Em grupos restritos, sites que dividem o mesmo endereço (CDN) abrem juntos para quem forja o nome de propósito.
- Importação do pfSense: usuários, senhas do painel, chaves de SSH e certificados não são importados. VLAN, PPPoE e
  agregação de placas foram testadas só com arquivos inventados. Confira a senha do DNS dinâmico depois de importar.
- Login pelo diretório: testado com OpenLDAP, ainda não com um Active Directory de verdade.
- Quem tem o perfil de consulta não troca a própria senha: o administrador troca em Sistema, Usuários.
- Trocar o MAC de uma placa em máquina virtual do VirtualBox com placa virtio só funciona com a placa em modo promíscuo
  dentro do Debian (`ip link set PLACA promisc on`).

## Licença

O ARGOS é livre para usar, mudar e distribuir, sob a licença [MIT](LICENSE). A fonte Commissioner, em `web/fonts`, segue a
[SIL Open Font License 1.1](web/fonts/OFL.txt). As listas de bloqueio, as regras de detecção e os pacotes do Debian são
baixados de quem os publica, na instalação ou depois, e cada um segue a sua própria licença.
