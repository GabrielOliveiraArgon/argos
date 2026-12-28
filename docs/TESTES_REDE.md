# Testes de rede

634 situações diferentes, tabela gerada no commit `90ffe01`: **634 passaram e 0 falharam**. 634 rodaram em VM Debian 13 e 0 só em código.

Em todas, o motor real do ARGOS aplica a configuração e pacotes reais atravessam o firewall. "VM" quer dizer dentro de uma VM Debian 13; "código" quer dizer o mesmo teste fora de VM. Os computadores, as operadoras e a internet são simulados. As rodadas foram feitas em grupos, durante as correções: vale o último resultado de cada situação.

**O que mudou no ARGOS:** 48 destes testes falhavam antes e agora passam, 7 deles porque usam uma opção que ainda não existia e os outros por defeito corrigido. Estão marcados com "falhava antes". No ARGOS de antes rodaram 538 das 634, então 48 é o mínimo.

**Reclamações reais de outros firewalls cobertas:** R01, R02, R03, R04, R05, R06, R07, R08, R09, R10, R11, R12, R13, R14, R15, R16, R17, R18, R19, R20, R21, R22, R23, R24, R25, R26, R27, R28, R29, R30, R31, R32, R33, R34, R35, R36, R37, R38, R39, R40, R41, R42, R43, R44, R45, R46.

## O que não foi testado

- **Equipamentos reais.** Nenhum teste usou modem, switch, placa de rede ou operadora de verdade.
- **Quedas longas.** Quedas de uma hora foram encurtadas para cerca de um minuto.
- **Velocidade máxima.** Os testes de banda medem limites de poucos megabits, não a capacidade do computador do firewall.
- **PPPoE** com estes cenários. O PPPoE é coberto por outro roteiro do laboratório (`lab/test_wan.sh`).
- **R47 (RADIUS sem resposta).** Não se aplica: a VPN do ARGOS não usa autenticação externa.

## Limites conhecidos do ARGOS

- Retirar uma liberação não corta as conexões já abertas por ela. Criar um bloqueio corta.
- Um bloqueio só por IPv4 não bloqueia o IPv6 do mesmo computador.
- A volta das conexões ao link principal é uma opção do link e vem desligada.
- Se os dois firewalls assumirem ao mesmo tempo sem que nenhum cabo tenha falhado, o painel avisa, mas não resolve sozinho.

| Área | Testes | Passaram | Em VM |
|---|---|---|---|
| Regras | 164 | 164 | 164 |
| Redirecionamentos e NAT | 87 | 87 | 87 |
| Roteamento | 55 | 55 | 55 |
| Links e failover | 51 | 51 | 51 |
| Alta disponibilidade | 46 | 46 | 46 |
| IP virtual | 16 | 16 | 16 |
| VPN WireGuard | 28 | 28 | 28 |
| VPN OpenVPN | 20 | 20 | 20 |
| VPN IPsec | 18 | 18 | 18 |
| VPNs em conjunto | 10 | 10 | 10 |
| VPN com dois firewalls | 11 | 11 | 11 |
| Banda | 39 | 39 | 39 |
| IPv6 | 41 | 41 | 41 |
| Links por DHCP | 8 | 8 | 8 |
| DNS e nomes com dois firewalls | 10 | 10 | 10 |
| Entrada do segundo firewall | 5 | 5 | 5 |
| Edição, nomes, IP público e DDNS | 25 | 25 | 25 |

## Regras

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| RG-001 | Firewall sem nenhuma regra criada | nada sai da rede, e o painel continua abrindo | passou | VM |
| RG-002 | Liberar só sites seguros (TCP 443) | 443 abre; 80 e UDP 443 não | passou | VM |
| RG-003 | Bloquear uma porta e liberar o resto | só a porta bloqueada para | passou | VM |
| RG-004 | As mesmas duas regras na ordem trocada | vale a primeira: a porta abre | passou | VM |
| RG-005 | Faixa de portas 8000 a 8010 | abre nas duas pontas e fecha logo depois delas | passou | VM |
| RG-006 | Faixas de portas sobrepostas na mesma regra | a regra carrega e vale para todas | passou | VM |
| RG-007 | Liberar só UDP numa porta | o TCP da mesma porta fica fechado | passou | VM |
| RG-008 | Regra de TCP e UDP juntos | os dois passam; ping não | passou | VM |
| RG-009 | Liberar só ping | ping responde e sites não abrem | passou | VM |
| RG-010 | Proibir ping e liberar o resto | ping para, sites abrem | passou | VM |
| RG-011 | Regra pela porta de origem | só passa quem sai por aquela porta | passou | VM |
| RG-012 | Regra com porta de origem e de destino | exige as duas ao mesmo tempo | passou | VM |
| RG-013 | Liberar só GRE (VPN antiga) | GRE passa e ESP não | passou | VM |
| RG-014 | Liberar só ESP (IPsec) | ESP passa e AH não | passou | VM |
| RG-015 | SCTP com porta | só a porta liberada abre | passou | VM |
| RG-016 | Protocolo pelo número (99) | passa só o protocolo escolhido | passou | VM |
| RG-017 | OSPF da rede local para a DMZ | passa pelo nome do protocolo | passou | VM |
| RG-018 | Bloquear ICMP só na versão 4 (número 1) | o ping IPv6 continua | passou | VM |
| RG-019 | Bloquear ICMP só na versão 6 (número 58) | o ping IPv4 continua | passou | VM |
| RG-020 | Primeira e última porta possíveis | 1 e 65535 funcionam na mesma regra | passou | VM |
| RG-021 | Regra para todas as portas (1-65535) de TCP | TCP passa inteiro e UDP não | passou | VM |
| RG-022 | Rejeitar TCP | o computador recebe a recusa na hora | passou | VM |
| RG-023 | Rejeitar UDP | o programa recebe erro em vez de esperar | passou | VM |
| RG-024 | Rejeitar ping | o ping mostra bloqueio administrativo | passou | VM |
| RG-025 | Rejeitar qualquer protocolo para um servidor | TCP, UDP e ping são recusados na hora | passou | VM |
| RG-026 | Rejeitar em IPv6 | o aviso chega também em IPv6 | passou | VM |
| RG-027 | Bloquear em silêncio e rejeitar em portas vizinhas | cada uma responde do seu jeito | passou | VM |
| RG-028 | Só um computador pode sair | os outros ficam sem internet | passou | VM |
| RG-029 | Um computador proibido e o resto livre | só ele para | passou | VM |
| RG-030 | Pedaço da rede (/30) | vale do .12 ao .15 e para no .11 | passou | VM |
| RG-031 | Rede escrita com o endereço de um computador (192.168.50.13/30) | o ARGOS entende a rede certa | passou | VM |
| RG-032 | Origem: todos menos um computador | só o citado fica fora | passou | VM |
| RG-033 | Origem: todos menos dois pedaços da rede | os dois pedaços ficam fora | passou | VM |
| RG-034 | Destino: todos menos a DMZ | internet abre e DMZ não | passou | VM |
| RG-035 | Destino proibido dentro de uma rede liberada | o específico colocado antes ganha | passou | VM |
| RG-036 | Só um servidor da internet liberado | o vizinho dele não abre | passou | VM |
| RG-037 | Origem, destino e porta na mesma regra | faltando um dos três, não passa | passou | VM |
| RG-038 | Regra com endereços IPv4 e IPv6 juntos | vale para os dois, cada um no seu | passou | VM |
| RG-039 | Regra só com endereço IPv4 | não libera nada em IPv6 | passou | VM |
| RG-040 | Regra marcada só para IPv4 | IPv6 fica fechado | passou | VM |
| RG-041 | Regra marcada só para IPv6 | IPv4 fica fechado | passou | VM |
| RG-042 | Origem IPv4 com destino IPv6 na mesma regra | a combinação impossível não libera nada | passou | VM |
| RG-043 | Grupo de computadores | vale para todos do grupo e só para eles | passou | VM |
| RG-044 | Todos menos um grupo | só o grupo fica fora | passou | VM |
| RG-045 | Grupo desativado usado numa liberação | a liberação não vale para ninguém | passou | VM |
| RG-046 | Grupo desativado em "todos menos o grupo" | não vira liberação geral | passou | VM |
| RG-047 | Grupo vazio usado num bloqueio | não bloqueia o escritório inteiro | passou | VM |
| RG-048 | Dois grupos e um endereço solto na mesma regra | qualquer um deles serve | passou | VM |
| RG-049 | Todos menos dois grupos | quem está em qualquer um dos dois fica fora | passou | VM |
| RG-050 | Grupo com redes uma dentro da outra | carrega sem erro e vale para tudo | passou | VM |
| RG-051 | Grupo com IPv4 e IPv6 do mesmo computador | o computador é reconhecido nos dois | passou | VM |
| RG-052 | Grupo de portas | abre as portas do grupo | passou | VM |
| RG-053 | Grupo de portas somado a uma porta solta | valem o grupo e a porta | passou | VM |
| RG-054 | Grupo de portas desativado | a regra não vira "todas as portas" | passou | VM |
| RG-055 | Grupo de portas vazio num bloqueio | não bloqueia todas as portas | passou | VM |
| RG-056 | Grupo de destino, grupo de origem e grupo de portas juntos | exige os três | passou | VM |
| RG-057 | Lista com 20 mil endereços | carrega e reconhece o último da lista | passou | VM |
| RG-058 | Lista de país que ainda não foi baixada, numa liberação e num bloqueio | sem lista nada muda; quando ela chega, vale sem recarregar as regras | passou | VM |
| RG-059 | "Só o que é do país" (todos menos a lista, bloqueados) antes de a lista chegar | o escritório não para enquanto a lista não chega | passou | VM |
| RG-060 | DMZ não alcança a rede local, mas a rede local alcança a DMZ | a resposta volta e o caminho inverso fica fechado | passou | VM |
| RG-061 | DMZ só com internet | sai para a internet e não entra na rede local | passou | VM |
| RG-062 | Regra que só vale saindo pelo link 2, com o tráfego no link 1 | não libera | passou | VM |
| RG-063 | Regra para duas redes de entrada | vale para as duas | passou | VM |
| RG-064 | Regra sem interface nenhuma, com origem na DMZ | vale pela origem | passou | VM |
| RG-065 | Uma porta da DMZ para um servidor da rede local | só essa porta, só esse servidor | passou | VM |
| RG-066 | Interface da DMZ desativada com regra citando ela | a regra some em vez de valer para todas | passou | VM |
| RG-067 | Regra com uma interface ativa e outra desativada | continua valendo para a ativa | passou | VM |
| RG-068 | Regra com destino na outra rede local e saída errada | não passa | passou | VM |
| RG-069 | Vizinho do provedor tenta falar direto com o IP interno de um servidor | não entra, mesmo com a rede local toda liberada para sair | passou | VM |
| RG-070 | Um provedor tenta usar o firewall como caminho até o outro provedor | o firewall não serve de ponte entre links | passou | VM |
| RG-071 | Pacote vindo da internet com endereço da própria rede local (falsificado) | é descartado antes das regras | passou | VM |
| RG-072 | Porta do próprio firewall sem regra | só painel e SSH respondem para a rede local | passou | VM |
| RG-073 | Regra de passagem para o IP do firewall | não abre porta no firewall | passou | VM |
| RG-074 | Regra de entrada abre um serviço no firewall | abre só para a rede escolhida | passou | VM |
| RG-075 | Regra de entrada que bloqueia tudo | painel e SSH continuam abrindo para a rede local | passou | VM |
| RG-076 | Acesso ao SSH pela internet liberado só para um IP | só aquele IP entra | passou | VM |
| RG-077 | Regra de entrada pelo endereço de destino do firewall | vale só naquele endereço | passou | VM |
| RG-078 | Painel permitido só pela rede de sincronismo | a rede local não abre mais o painel nem o SSH | passou | VM |
| RG-079 | Painel permitido também na DMZ | abre nas duas redes escolhidas | passou | VM |
| RG-080 | Rede da DMZ tenta abrir o painel pelo IP da rede local | não abre | passou | VM |
| RG-081 | Porta do SSH trocada para 2222 | abre na nova e fecha na antiga | passou | VM |
| RG-082 | Painel pela internet sem regra | não responde em nenhum dos dois links | passou | VM |
| RG-083 | Ping no firewall | responde para a rede local e a DMZ, não para a internet | passou | VM |
| RG-084 | Ping pela internet ligado | responde nos dois links, e as portas continuam fechadas | passou | VM |
| RG-085 | Rede local acessa o firewall pelo IP da internet dele | SSH abre como pelo IP interno | passou | VM |
| RG-086 | Serviço de hora (NTP) do firewall | a rede local e a DMZ usam; a internet não | passou | VM |
| RG-087 | Serviço de hora desligado | a porta fecha | passou | VM |
| RG-088 | DNS do firewall | a rede local pergunta; a internet não | passou | VM |
| RG-089 | DNS do firewall desligado | a porta fecha também para a rede local | passou | VM |
| RG-090 | Monitoramento Nagios liberado para um servidor | só o servidor citado chega à porta 5666, por qualquer link | passou | VM |
| RG-091 | Nagios configurado sem o pacote instalado | a porta não abre | passou | VM |
| RG-092 | Vinte alterações de regras seguidas durante uma transferência | a transferência não cai | passou | VM |
| RG-093 | Alteração recusada por erro | as regras anteriores continuam valendo por inteiro | passou | VM |
| RG-094 | Alteração cancelada antes de confirmar | as regras voltam a ser as de antes | passou | VM |
| RG-095 | Alguém apaga as regras pelo terminal | a próxima gravação recoloca tudo, mesmo sem mudança nas regras | passou | VM |
| RG-096 | Outro programa tem regras próprias no mesmo servidor | o ARGOS não apaga nem altera as regras dele | passou | VM |
| RG-097 | Firewall liga com o painel parado | o carregador de partida põe as regras salvas e só então libera a passagem | passou | VM |
| RG-098 | Arquivo de regras danificado no disco quando o firewall liga | nada passa e nada entra pela internet, em vez de ficar aberto | passou | VM |
| RG-099 | 500 regras cadastradas | carregam em menos de 10 s e a última ainda vale | passou | VM |
| RG-100 | Regra desativada no meio da lista | é como se não existisse | passou | VM |
| RG-101 | Regra liberando repetida duas vezes | não atrapalha | passou | VM |
| RG-102 | Exceção para uma pessoa acima de um bloqueio geral | ela passa e os outros não | passou | VM |
| RG-103 | Bloqueio de saída de e-mail (25) com liberação só do servidor | o servidor envia e os computadores não | passou | VM |
| RG-104 | Limite de 3 conexões por computador | a quarta não abre, e o computador ao lado tem as três dele | passou | VM |
| RG-105 | Limite de conexões depois que as antigas fecham | a vaga é liberada e a nova abre | passou | VM |
| RG-106 | Regra que rejeita acima de 2 conexões, com liberação embaixo | até 2 passam, a terceira é recusada na hora | passou | VM |
| RG-107 | Limite de conexões numa porta só | o limite não conta as conexões das outras portas | passou | VM |
| RG-108 | Horário que inclui agora | a liberação vale | passou | VM |
| RG-109 | Horário que terminou há 2 minutos | a liberação já não vale | passou | VM |
| RG-110 | Horário que começa daqui a 5 minutos | a liberação ainda não vale | passou | VM |
| RG-111 | Horário certo no dia errado | não vale hoje | passou | VM |
| RG-112 | Dia inteiro só hoje | vale | passou | VM |
| RG-113 | Todos os dias menos hoje | não vale | passou | VM |
| RG-114 | Período que começou ontem e atravessa a meia-noite até agora | vale pelo dia em que começou | passou | VM |
| RG-115 | Período que atravessa a meia-noite, mas começaria só hoje mais tarde | ainda não vale | passou | VM |
| RG-116 | Escritório em Manaus, com outro fuso | o horário é o do escritório, não o de Brasília | passou | VM |
| RG-117 | Escritório em Manaus com o horário escrito como se fosse Brasília | não vale, porque lá é uma hora a menos | passou | VM |
| RG-118 | Fuso com meia hora (Índia) | a conta do horário continua certa | passou | VM |
| RG-119 | Fuso do outro lado do mundo, com outro dia da semana | vale o dia de lá | passou | VM |
| RG-120 | Bloqueio só no horário de trabalho, agora dentro dele | bloqueia, e o resto continua | passou | VM |
| RG-121 | Bloqueio só no horário de trabalho, agora fora dele | não bloqueia | passou | VM |
| RG-122 | Regra que libera, com registro ligado | a passagem é registrada com o nome da regra | passou | VM |
| RG-123 | Regra que bloqueia, com registro ligado | o bloqueio é registrado uma vez, e não como bloqueio geral | passou | VM |
| RG-124 | Regra que rejeita, com registro ligado | o registro diz que foi rejeitado | passou | VM |
| RG-125 | Tráfego que nenhuma regra libera | aparece nos registros como bloqueio geral | passou | VM |
| RG-126 | Registro do bloqueio geral desligado | nada é registrado | passou | VM |
| RG-127 | Regra sem registro ligado | passa sem registrar | passou | VM |
| RG-128 | Varredura vinda da internet | fica registrada mesmo sem regra nenhuma | passou | VM |
| RG-129 | Contador de uma regra | sobe quando ela é usada e não quando outra é | passou | VM |
| RG-130 | Contador do bloqueio geral | conta o que foi barrado, vindo de dentro e da internet | passou | VM |
| RG-131 | Faixa de portas invertida (100-50) | é recusado com explicação ("porta inválida") e nada muda na rede | passou | VM |
| RG-132 | Porta 0 | é recusado com explicação ("porta inválida") e nada muda na rede | passou | VM |
| RG-133 | Porta em regra de ping | é recusado com explicação ("portas exigem o protocolo") e nada muda na rede | passou | VM |
| RG-134 | Regra de entrada com link escolhido | é recusado com explicação ("só valem em regras de passagem") e nada muda na rede | passou | VM |
| RG-135 | Regra apontando para interface que não existe | é recusado com explicação ("não existe") e nada muda na rede | passou | VM |
| RG-136 | Regra apontando para link que não existe | é recusado com explicação ("não existe") e nada muda na rede | passou | VM |
| RG-137 | Grupo de portas usado como endereço | é recusado com explicação ("não existe") e nada muda na rede | passou | VM |
| RG-138 | Duas regras com o mesmo identificador | é recusado com explicação ("id repetido (regra)") e nada muda na rede | passou | VM |
| RG-139 | Máscara impossível (/33) | é recusado com explicação ("valor inválido") e nada muda na rede | passou | VM |
| RG-140 | Hora impossível (25:00) | é recusado com explicação ("formato inválido") e nada muda na rede | passou | VM |
| RG-141 | Horário sem nenhum dia | é recusado com explicação ("ao menos 1") e nada muda na rede | passou | VM |
| RG-142 | Fuso horário inventado numa regra com horário | é recusado com explicação ("fuso horário desconhecido") e nada muda na rede | passou | VM |
| RG-143 | Protocolo 256 | é recusado com explicação ("protocolo inválido") e nada muda na rede | passou | VM |
| RG-144 | Porta do painel igual à do SSH | é recusado com explicação ("já é usada por outro serviço") e nada muda na rede | passou | VM |
| RG-145 | Bloqueio novo com a conexão já aberta (R01) | ela cai, e as de outra porta e de outro computador continuam | passou (falhava antes) | VM |
| RG-146 | Bloqueio novo que rejeita, com a conexão já aberta (R01) | ela cai e as outras continuam | passou (falhava antes) | VM |
| RG-147 | Bloqueio de um servidor da internet com conexão aberta nele (R01) | cai só a dele | passou (falhava antes) | VM |
| RG-148 | Bloqueio novo colocado abaixo da liberação que já valia (R01) | a conexão continua, porque a liberação vem antes | passou | VM |
| RG-149 | Exceção acima de um bloqueio geral novo (R01) | a conexão da exceção continua e a dos outros cai | passou | VM |
| RG-150 | Regra de bloqueio desativada ao ser criada (R01) | nada cai | passou | VM |
| RG-151 | Bloqueio que só vale acima de 5 conexões (R01) | a conexão única continua | passou | VM |
| RG-152 | Bloqueio novo por grupo de computadores (R01) | cai a de quem está no grupo | passou (falhava antes) | VM |
| RG-153 | Computador acrescentado a um grupo já bloqueado (R01) | a conexão aberta dele cai | passou (falhava antes) | VM |
| RG-154 | Bloqueio novo da rede local para a DMZ (R01) | a conexão com o servidor da DMZ cai e a da internet continua | passou (falhava antes) | VM |
| RG-155 | Bloqueio novo de um IP da internet que usa um redirecionamento (R01) | a conexão dele cai e a de outro IP continua | passou (falhava antes) | VM |
| RG-156 | Bloqueio novo em IPv6 (R01) | a conexão IPv6 cai e a IPv4 continua | passou (falhava antes) | VM |
| RG-157 | Bloqueio novo de quem está no SSH do firewall pela internet (R01) | a sessão dele cai | passou (falhava antes) | VM |
| RG-158 | Bloqueio de entrada geral com o SSH aberto pela rede local (R01) | a sessão de quem administra não cai | passou | VM |
| RG-159 | Bloqueio novo durante uma chamada por UDP (R01) | o que o computador manda e o que o outro lado manda param | passou (falhava antes) | VM |
| RG-160 | Bloqueio retirado logo depois de cortar uma conexão (R01) | a mesma conexão volta a passar | passou (falhava antes) | VM |
| RG-161 | Bloqueio por horário começa com um vídeo já aberto (R01) | a conexão cai em até 30 s, e as outras continuam | passou (falhava antes) | VM |
| RG-162 | Liberação por horário termina com a conexão ainda aberta (R01) | a conexão cai em até 30 s, e as outras continuam | passou (falhava antes) | VM |
| RG-163 | Gravar outra coisa com os contadores em uso (R08) | os contadores das regras não zeram nem dobram | passou (falhava antes) | VM |
| RG-164 | 20 gravações seguidas com ping e chamada em andamento (R03) | nenhum pacote perdido e nenhuma espera acima de 100 ms | passou | VM |

## Redirecionamentos e NAT

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| RD-001 | Um serviço publicado | abre de fora, o servidor vê o IP real do visitante e a porta ao lado fica fechada | passou | VM |
| RD-002 | Porta de fora diferente da porta do servidor | entra na de fora e chega na do servidor | passou | VM |
| RD-003 | Faixa de portas mantida | cada porta chega na mesma do servidor, nas duas pontas | passou | VM |
| RD-004 | Faixa de portas deslocada | a primeira cai na primeira e a última na última | passou | VM |
| RD-005 | Faixa deslocada que se sobrepõe a ela mesma | não embaralha as portas | passou | VM |
| RD-006 | Serviço UDP publicado | UDP abre e TCP da mesma porta não | passou | VM |
| RD-007 | Serviço TCP e UDP na mesma porta | os dois abrem | passou | VM |
| RD-008 | TCP para um servidor e UDP da mesma porta para outro | cada um vai para o seu | passou | VM |
| RD-009 | Duas portas para o mesmo serviço | as duas abrem | passou | VM |
| RD-010 | Dois redirecionamentos na mesma porta | vale o primeiro da lista | passou | VM |
| RD-011 | Porta dentro de uma faixa que vai para outro servidor, com a exceção antes | a exceção ganha | passou | VM |
| RD-012 | Serviço publicado só para um IP de fora | outro IP não entra | passou | VM |
| RD-013 | Serviço publicado para uma rede de fora | vale para a rede e não para o resto | passou | VM |
| RD-014 | Mesma porta indo para servidores diferentes conforme quem vem | cada origem no seu servidor | passou | VM |
| RD-015 | Servidor publicado na DMZ | abre de fora | passou | VM |
| RD-016 | Porta 22 publicada para um servidor | de fora cai no servidor e a rede local continua no SSH do firewall | passou | VM |
| RD-017 | Porta 443 publicada e navegação da rede local | ninguém da rede local é desviado ao abrir outros sites | passou | VM |
| RD-018 | Endereço de destino de fora diferente do link | o redirecionamento não pega o que é para outro IP | passou | VM |
| RD-019 | Mesma porta em dois IPs do mesmo link | cada IP no seu servidor | passou | VM |
| RD-020 | Servidor VPN antigo na rede interna (GRE) | GRE chega ao servidor e ESP não | passou | VM |
| RD-021 | Servidor IPsec na rede interna (ESP e portas) | ESP e as portas UDP chegam ao mesmo servidor | passou | VM |
| RD-022 | Todas as portas TCP para um servidor | o painel e o SSH continuam abrindo pela rede local | passou | VM |
| RD-023 | Duzentos redirecionamentos | o primeiro, o do meio e o último funcionam | passou | VM |
| RD-024 | Redirecionamento desativado (R13) | a porta fica fechada de fato | passou | VM |
| RD-025 | Destino desligado | não abre, e o visitante não cai em outro computador | passou | VM |
| RD-026 | Interface do redirecionamento desativada | não passa a valer em outro link | passou | VM |
| RD-027 | Redirecionamento desligado e ligado de novo (R13) | fecha e reabre junto, sem sobra | passou | VM |
| RD-028 | Serviço publicado só no segundo link (R11) | abre por ele, com o tráfego normal saindo pelo primeiro | passou | VM |
| RD-029 | Mesma porta publicada nos dois links (R12) | as duas entradas abrem ao mesmo tempo, de dentro e de fora | passou | VM |
| RD-030 | Mesma porta nos dois links, para servidores diferentes | cada link no seu | passou | VM |
| RD-031 | UDP publicado no segundo link | a resposta volta pelo link em que entrou | passou | VM |
| RD-032 | Servidor da DMZ publicado no segundo link | abre | passou | VM |
| RD-033 | Publicado no segundo link, com uma regra mandando o servidor sair pelo primeiro | a resposta ainda volta pelo segundo | passou | VM |
| RD-034 | Vizinho do segundo provedor abre o serviço | a resposta volta direto a ele | passou | VM |
| RD-035 | Rede local abre o serviço pelo IP da internet (R10) | funciona sem configuração extra e o servidor vê sempre o IP do firewall | passou | VM |
| RD-036 | O próprio servidor abre o serviço pelo IP da internet | funciona | passou | VM |
| RD-037 | DMZ abre pelo IP da internet um serviço da rede local | funciona só na porta publicada, e o servidor vê o IP real | passou | VM |
| RD-038 | Rede local abre pelo IP da internet um serviço da DMZ | funciona e o servidor vê o IP real | passou | VM |
| RD-039 | Acesso de dentro desligado no redirecionamento | de fora abre e de dentro não | passou | VM |
| RD-040 | Acesso de dentro com porta trocada | chega na porta certa do servidor | passou | VM |
| RD-041 | Acesso de dentro com faixa deslocada | chega na porta certa do servidor | passou | VM |
| RD-042 | Acesso de dentro por UDP | funciona | passou | VM |
| RD-043 | Acesso de dentro quando o serviço só aceita um IP de fora | a rede local não entra pelo IP da internet | passou | VM |
| RD-044 | Acesso de dentro com o painel na mesma porta | pelo IP interno abre o firewall, pelo IP da internet abre o servidor | passou | VM |
| RD-045 | Acesso de dentro pelo segundo IP do link | vai para o servidor daquele IP | passou | VM |
| RD-046 | Bloqueio de um IP de fora com o serviço publicado | o IP bloqueado não entra e os outros entram | passou | VM |
| RD-047 | Bloqueio pelo servidor de destino | nem publicado abre | passou | VM |
| RD-048 | Bloqueio pela porta do servidor, e não pela de fora | vale a porta do servidor | passou | VM |
| RD-049 | Limite de conexões num serviço publicado | a regra de liberação com limite vale antes do redirecionamento | passou | VM |
| RD-050 | Servidor sem saída para a internet, mas publicado | atende quem vem de fora e não inicia nada | passou | VM |
| RD-051 | Ping no link com serviço publicado | o ping não é redirecionado | passou | VM |
| RD-052 | Redirecionamento com registro ligado | a entrada é registrada com o nome dele | passou | VM |
| RD-053 | Contador do redirecionamento | sobe quando alguém de fora entra | passou | VM |
| RD-054 | Redirecionamento removido com um visitante conectado | a conexão aberta termina normalmente e ninguém novo entra | passou | VM |
| RD-055 | Servidor de destino trocado com um visitante conectado | quem já estava fica no servidor antigo, e os novos vão ao novo | passou | VM |
| RD-056 | Mesma porta publicada em IPv4 e em IPv6 (R14) | os dois são aceitos e abrem | passou | VM |
| RD-057 | Redirecionamento em IPv6 com porta trocada | chega na porta certa | passou | VM |
| RD-058 | Redirecionamento só em IPv4 | a porta não abre em IPv6 | passou | VM |
| RD-059 | Servidor IPv6 com endereço público, sem redirecionamento | só abre com uma regra | passou | VM |
| RD-060 | Rede local abre pelo IPv6 da internet | funciona como em IPv4 | passou | VM |
| RD-061 | NAT 1:1 na saída | o servidor sai com o IP dele e os outros com o do link | passou | VM |
| RD-062 | NAT 1:1 sem regra de entrada | o IP exclusivo não abre nada sozinho | passou | VM |
| RD-063 | NAT 1:1 com regra de entrada | abre só a porta da regra, e o servidor vê o IP real | passou | VM |
| RD-064 | NAT 1:1 acessado de dentro | a rede local chega ao servidor pelo IP exclusivo | passou | VM |
| RD-065 | NAT 1:1 e redirecionamento de uma porta no mesmo IP | o redirecionamento ganha na porta dele | passou | VM |
| RD-066 | NAT 1:1 desativado | o servidor volta a sair com o IP do link | passou | VM |
| RD-067 | NAT 1:1 na saída por UDP e ping | todos os protocolos saem com o IP exclusivo | passou | VM |
| RD-068 | Dois NAT 1:1 | cada servidor com o seu IP | passou | VM |
| RD-069 | Saída automática | IPv4 sai com o IP do link e IPv6 com o do próprio computador | passou | VM |
| RD-070 | Saída automática entre redes internas | o servidor da DMZ vê o IP real do computador | passou | VM |
| RD-071 | NAT de saída manual sem nenhuma regra | nada sai com IP interno disfarçado: a internet não responde | passou | VM |
| RD-072 | NAT de saída manual só para uma parte da rede | só ela navega | passou | VM |
| RD-073 | NAT de saída manual com IP fixo | sai com o IP escolhido | passou | VM |
| RD-074 | Duas regras de saída manual | vale a primeira que combina | passou | VM |
| RD-075 | NAT de saída manual para a DMZ | a DMZ passa a ver o IP do firewall | passou | VM |
| RD-076 | Regra de saída manual com o modo automático | o automático continua mandando no link | passou | VM |
| RD-077 | Regra manual de saída desativada | não vale | passou | VM |
| RD-078 | Mil conexões ao mesmo tempo saindo por um IP só | todas abrem e nenhuma recebe a resposta de outra | passou | VM |
| RD-079 | Dois computadores usando a mesma porta de origem para o mesmo site | os dois abrem ao mesmo tempo | passou | VM |
| RD-080 | Redirecionamento sem porta | é recusado com explicação ("porta") e nada muda na rede | passou | VM |
| RD-081 | GRE com porta | é recusado com explicação ("não") e nada muda na rede | passou | VM |
| RD-082 | Faixa deslocada que passa de 65535 | é recusado com explicação ("65535") e nada muda na rede | passou | VM |
| RD-083 | Redirecionamento com destino IPv6 e IP externo IPv4 | é recusado com explicação ("mesma família") e nada muda na rede | passou | VM |
| RD-084 | Redirecionamento numa interface que não existe | é recusado com explicação ("não existe") e nada muda na rede | passou | VM |
| RD-085 | NAT 1:1 entre IPv4 e IPv6 | é recusado com explicação ("mesma família") e nada muda na rede | passou | VM |
| RD-086 | NAT de saída com origem IPv6 e IP de saída IPv4 | é recusado com explicação ("mesma família") e nada muda na rede | passou | VM |
| RD-087 | Destino do redirecionamento escrito com nome | é recusado com explicação ("endereço") e nada muda na rede | passou | VM |

## Roteamento

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| RT-001 | Rota para uma rede atrás de outro roteador da rede local | os computadores alcançam a rede, por TCP, UDP e ping | passou (falhava antes) | VM |
| RT-002 | A mesma rede sem a rota | o tráfego não acha o caminho | passou | VM |
| RT-003 | Rota desativada | deixa de valer | passou | VM |
| RT-004 | DMZ alcança a rede atrás do roteador da rede local | passa com regra, com o IP real | passou | VM |
| RT-005 | DMZ sem regra para a rede atrás do roteador | a rota sozinha não abre a passagem | passou | VM |
| RT-006 | Rede atrás do roteador sai para a internet | sai com o IP do link | passou | VM |
| RT-007 | Rede atrás do roteador sem rota de volta | não navega | passou | VM |
| RT-008 | Duas rotas, uma dentro da outra | vale a mais específica | passou (falhava antes) | VM |
| RT-009 | Rota para um único computador (/32) | só ele é alcançado | passou (falhava antes) | VM |
| RT-010 | Rota escrita com o IP de um computador da rede (10.20.5.5/16) | o ARGOS entende a rede certa | passou (falhava antes) | VM |
| RT-011 | Rota para a rede de uma filial pelo primeiro link | sai pelo link escolhido | passou | VM |
| RT-012 | Rota para um site por um link, com o padrão no outro | só aquele site usa o link da rota | passou | VM |
| RT-013 | Regra manda um computador pelo link 1 e há rota do site pelo link 2 | a rota cadastrada vence | passou | VM |
| RT-014 | Rota em IPv6 para uma rede atrás do roteador | a rota entra e o tráfego vai ao roteador | passou (falhava antes) | VM |
| RT-015 | Rota cujo próximo roteador está desligado | só aquela rede para, o resto navega | passou | VM |
| RT-016 | Rota trocada de roteador | a nova vale na mesma gravação e a antiga some (R07) | passou (falhava antes) | VM |
| RT-017 | Computador que já usa o outro roteador direto, e a resposta volta por ele (caminho diferente na ida e na volta) | a conexão abre e continua | passou (falhava antes) | VM |
| RT-018 | Rede atrás do roteador abre um serviço da rede local | abre e continua, mesmo com a ida direta e a volta pelo firewall | passou (falhava antes) | VM |
| RT-019 | Bloqueio de um sistema atrás de outro roteador da mesma rede | a porta bloqueada não abre e a outra abre | passou (falhava antes) | VM |
| RT-020 | Pacote solto, sem conexão, entre redes diferentes | continua barrado: a folga vale só dentro da mesma rede | passou | VM |
| RT-021 | Bloqueio novo de um sistema atrás de outro roteador da mesma rede (R01) | a conexão aberta cai | passou (falhava antes) | VM |
| RT-022 | Um computador sai pelo segundo link | só ele | passou | VM |
| RT-023 | Um serviço (porta 25) sai pelo segundo link | e-mail por um link e sites pelo outro | passou | VM |
| RT-024 | Um destino sai pelo segundo link | só aquele destino | passou | VM |
| RT-025 | UDP pelo segundo link | a resposta volta certa | passou | VM |
| RT-026 | Ping pelo segundo link | responde | passou | VM |
| RT-027 | Regra com link escolhido abaixo de uma liberação geral | a primeira regra vence e o link escolhido não é usado | passou | VM |
| RT-028 | Bloqueio acima da regra com link escolhido | o bloqueio vale | passou | VM |
| RT-029 | Regra com link escolhido e destino na DMZ | a rede interna não é mandada para a internet | passou | VM |
| RT-030 | Regra com link escolhido e destino atrás de outro roteador | a rota interna continua valendo | passou (falhava antes) | VM |
| RT-031 | Regra com link escolhido e o painel do firewall | o painel continua abrindo | passou | VM |
| RT-032 | DMZ pelo segundo link e rede local pelo primeiro | cada rede no seu | passou | VM |
| RT-033 | Regra com link escolhido desativada | volta ao link padrão | passou | VM |
| RT-034 | Regra apontando para um link desativado | sai pelo link padrão em vez de ficar sem internet | passou | VM |
| RT-035 | Grupo de computadores pelo segundo link | todos do grupo e só eles | passou | VM |
| RT-036 | Todos menos um computador pelo segundo link | só ele fica no primeiro | passou | VM |
| RT-037 | Regra com link IPv4 e um computador que também tem IPv6 | o IPv6 sai pelo link IPv6 normal | passou | VM |
| RT-038 | NAT de saída manual junto com link escolhido | sai pelo link escolhido com o IP dele | passou | VM |
| RT-039 | Link escolhido na regra trocado com uma conexão aberta | a aberta segue no link antigo e a nova usa o novo | passou | VM |
| RT-040 | Dois links iguais dividindo a carga | os dois recebem conexões e nenhuma se perde | passou | VM |
| RT-041 | Divisão com peso 3 para 1 | o link de peso maior recebe bem mais | passou | VM |
| RT-042 | Divisão de carga e uma regra com link escolhido | quem tem link escolhido não entra na divisão | passou | VM |
| RT-043 | Divisão de carga com serviço publicado nos dois links | cada resposta volta pelo link em que entrou | passou | VM |
| RT-044 | Mesma pessoa abrindo várias conexões com o mesmo site em links divididos | o site vê sempre o mesmo IP, e o login não cai | passou | VM |
| RT-045 | Computadores navegando por TCP, UDP e ping | nenhum pacote com IP interno aparece na rua dos dois provedores | passou | VM |
| RT-046 | Pacote para uma rede interna que não existe (10.99.0.0/16) | é observado se sai para o provedor | passou | VM |
| RT-047 | Rota de saída de cada link | o teste de cada link sai só pelo próprio link | passou | VM |
| RT-048 | Traceroute da rede local | o firewall aparece como primeiro salto | passou | VM |
| RT-049 | Pacote maior que o permitido, com proibição de dividir | o computador recebe o aviso do tamanho certo | passou | VM |
| RT-050 | Internet apagada e gravada de novo (R21) | sempre há rota de saída | passou | VM |
| RT-051 | Rota padrão apagada pelo terminal | a próxima gravação recoloca | passou | VM |
| RT-052 | Rota com destino e roteador de versões de IP diferentes | é recusado com explicação ("próximo salto") e nada muda na rede | passou | VM |
| RT-053 | Rota com máscara impossível | é recusado com explicação ("inválid") e nada muda na rede | passou | VM |
| RT-054 | Dois links na mesma interface e mesma versão de IP | é recusado com explicação ("já existe outro link") e nada muda na rede | passou | VM |
| RT-055 | Link IPv4 testado por um endereço IPv6 | é recusado com explicação ("versões de IP") e nada muda na rede | passou | VM |

## Links e failover

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| LK-001 | Provedor principal sem internet, com o cabo ligado | o tráfego passa ao reserva em até 8 s | passou | VM |
| LK-002 | Cabo do link principal solto | o tráfego passa ao reserva em até 3 s | passou | VM |
| LK-003 | Placa do link principal desativada pelo sistema | o tráfego passa ao reserva | passou | VM |
| LK-004 | Só o reserva cai | nada muda para quem está navegando | passou | VM |
| LK-005 | Os dois links caem | há um aviso crítico, e a rede local e a DMZ continuam se falando | passou | VM |
| LK-006 | Os dois caem e só o reserva volta | a internet volta por ele em até 5 s, sem esperar a carência | passou | VM |
| LK-007 | Os dois caem e voltam juntos | a internet volta em até 5 s | passou | VM |
| LK-008 | Perda de 100% por só 1 segundo | não troca de link | passou | VM |
| LK-009 | Perda de 10% no link principal | fica no principal | passou | VM |
| LK-010 | Perda de 90% no link principal | passa ao reserva | passou | VM |
| LK-011 | Atraso acima do limite configurado | passa ao reserva, e o aviso cita a latência | passou | VM |
| LK-012 | Atraso alto, mas abaixo do limite | fica no principal | passou | VM |
| LK-013 | Atraso variando muito (300 ms para mais e para menos) | não fica trocando de link | passou | VM |
| LK-014 | O IP usado no teste para de responder, com a internet boa (R18) | observa-se o que acontece com um só IP de teste e dois links | passou | VM |
| LK-015 | Um só link, e o IP de teste para de responder com a internet boa (R18) | a internet continua funcionando | passou | VM |
| LK-016 | Um só link com 70% de perda (R19) | a conexão aberta e a rota ficam | passou | VM |
| LK-017 | Principal cai com um download em andamento | o download para, e a nova tentativa abre na hora pelo reserva | passou | VM |
| LK-018 | Principal cai no meio de uma chamada UDP que não para de falar (R16) | a chamada continua pelo reserva sem o telefone reiniciar | passou | VM |
| LK-019 | Principal cai com conexões abertas pelo reserva | as do reserva não caem | passou | VM |
| LK-020 | Principal cai com conexões entre a rede local e a DMZ | elas não caem | passou | VM |
| LK-021 | Principal volta com um download aberto no reserva | novas conexões voltam ao principal, e o download termina no reserva | passou (falhava antes) | VM |
| LK-022 | Principal volta, com a opção de trazer as conexões ligada (R16) | a conexão do reserva é encerrada para recomeçar pelo principal | passou (falhava antes) | VM |
| LK-023 | Principal volta com uma chamada UDP aberta, sem a opção (R16) | a chamada fica no reserva enquanto falar | passou (falhava antes) | VM |
| LK-024 | Principal volta com uma chamada UDP aberta, com a opção ligada (R16) | a chamada passa ao principal sozinha | passou (falhava antes) | VM |
| LK-025 | Principal volta com a opção ligada e um visitante num serviço publicado no reserva (R16) | o visitante não cai | passou (falhava antes) | VM |
| LK-026 | Principal volta com a opção ligada e uma regra que manda um computador pelo reserva (R16) | a conexão dele não cai | passou (falhava antes) | VM |
| LK-027 | Regra manda pelo principal, ele cai, e depois volta com a conexão aberta no reserva | a conexão aberta no reserva não é partida ao meio | passou (falhava antes) | VM |
| LK-028 | Principal volta e cai de novo dentro da carência | o tráfego não volta antes da hora | passou | VM |
| LK-029 | Principal volta | só recebe tráfego depois de cerca de 20 s sem falha; com quedas seguidas, a espera dobra até 5 minutos | passou | VM |
| LK-030 | Link que cai duas vezes em 10 minutos | a segunda volta espera o dobro | passou | VM |
| LK-031 | Serviço publicado nos dois links, principal fora (R11) | continua abrindo pelo reserva | passou | VM |
| LK-032 | Serviço publicado nos dois links, reserva fora (R11) | continua abrindo pelo principal | passou | VM |
| LK-033 | Visitante conectado pelo reserva quando o principal cai (R11) | o visitante não cai | passou | VM |
| LK-034 | Regra manda um computador pelo reserva e o reserva cai | ele sai pelo principal em vez de ficar sem internet | passou | VM |
| LK-035 | Regra manda um computador pelo reserva, que cai e volta | ele volta a usar o reserva | passou | VM |
| LK-036 | Dois links dividindo a carga e um cai | todas as conexões novas saem pelo que ficou | passou | VM |
| LK-037 | Dois links dividindo a carga, um cai e volta | a divisão recomeça | passou | VM |
| LK-038 | Conexões do link que ficou, quando o outro da divisão cai | elas não caem | passou | VM |
| LK-039 | Gravar uma regra com o principal fora | o tráfego continua no reserva | passou | VM |
| LK-040 | Trocar a prioridade dos links com os dois no ar | o tráfego novo passa ao novo principal e a conexão aberta não cai | passou | VM |
| LK-041 | Desativar o link em uso pelo painel | o tráfego passa ao outro | passou | VM |
| LK-042 | Apagar o link reserva com o principal no ar | nada muda na navegação | passou | VM |
| LK-043 | Apagar o link principal com ele fora do ar | o reserva continua | passou | VM |
| LK-044 | Alguém apaga a rota de saída pelo terminal | o ARGOS recoloca em até 7 s | passou | VM |
| LK-045 | Alguém apaga a regra de rota do reserva pelo terminal | o ARGOS recoloca sozinho | passou | VM |
| LK-046 | Dez quedas e voltas curtas seguidas do principal (R17) | o tráfego fica no reserva, sem ficar indo e voltando | passou | VM |
| LK-047 | Cabo do principal solto e recolocado (R20) | o link volta sozinho | passou | VM |
| LK-048 | Avisos de queda e volta | cada mudança gera um aviso com o nome do link e o motivo, sem repetir | passou | VM |
| LK-049 | Terceiro link como segunda reserva | com os dois primeiros fora, ele assume | passou | VM |
| LK-050 | IPv6 do principal cai e o IPv4 continua (R25) | o IPv4 não é afetado | passou | VM |
| LK-051 | IPv4 do principal cai e o IPv6 continua | o IPv6 fica no link dele | passou | VM |

## Alta disponibilidade

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| HA-001 | Par em funcionamento normal | os quatro IPs virtuais estão só no firewall 1 | passou | VM |
| HA-002 | Internet pelo par | o site vê o IP virtual do link, e não o IP de um dos firewalls | passou | VM |
| HA-003 | Firewall reserva acessado pelo IP dele | o painel e o SSH de cada um abrem pelo próprio IP | passou | VM |
| HA-004 | Reserva usa o IP virtual (R33) | ping, DNS e hora pelo IP virtual respondem ao reserva | passou | VM |
| HA-005 | Um computador da rede local manda anúncio falso de firewall principal | observa-se se ele toma o comando | passou | VM |
| HA-006 | Internet do firewall reserva parado | o reserva testa os próprios links e os mostra no ar | passou | VM |
| HA-007 | Firewall principal perde a energia | a rede volta em até 6 s pelo outro, com o mesmo IP | passou | VM |
| HA-008 | Principal perde a energia com um download em andamento | o download continua sem reconectar | passou | VM |
| HA-009 | Principal perde a energia com 60 conexões abertas | nenhuma cai | passou | VM |
| HA-010 | Principal perde a energia com um visitante num serviço publicado | o visitante não cai | passou | VM |
| HA-011 | Principal perde a energia com uma conexão entre a rede local e a DMZ | ela não cai | passou | VM |
| HA-012 | Principal perde a energia com uma conexão mandada pelo segundo link por uma regra | ela continua, pelo mesmo link | passou | VM |
| HA-013 | Principal perde a energia no meio de uma chamada UDP | a chamada continua e o outro lado vê o mesmo IP e a mesma porta | passou | VM |
| HA-014 | Programa do IP virtual do principal é encerrado à força | o serviço volta sozinho e a rede não fica sem dono | passou | VM |
| HA-015 | Firewall 1 volta depois da queda | ele reassume sozinho, e a rede para no máximo 3 s | passou | VM |
| HA-016 | Firewall 1 volta com um download aberto no 2 (R27) | o download atravessa a ida e a volta | passou | VM |
| HA-017 | Firewall 1 volta quando a configuração mudou na ausência dele | ele recebe a mudança antes de reassumir | passou | VM |
| HA-018 | Volta automática desligada | o firewall 1 volta como reserva e o 2 continua | passou | VM |
| HA-019 | Reserva perde a energia | ninguém percebe | passou | VM |
| HA-020 | Os dois perdem a energia e voltam juntos | só um assume e a internet volta | passou | VM |
| HA-021 | Os dois perdem a energia e só o reserva volta | ele assume sozinho e a internet volta | passou | VM |
| HA-022 | Troca planejada pelo painel | a rede para no máximo 1 s | passou | VM |
| HA-023 | Troca planejada com um download e uma sessão aberta | nada cai | passou | VM |
| HA-024 | Troca planejada e volta, três vezes seguidas | sempre há um só no comando, e a conexão aberta sobrevive | passou | VM |
| HA-025 | Troca pedida com o reserva desligado | é recusada, e a rede não fica sem dono | passou | VM |
| HA-026 | Troca pedida no firewall que já é reserva | é recusada | passou | VM |
| HA-027 | Cabo da rede local do principal solto | o outro assume, e a conexão aberta continua | passou | VM |
| HA-028 | Cabo da DMZ do principal solto | o outro assume | passou | VM |
| HA-029 | Cabo da DMZ solto nos dois | ninguém troca, e a internet continua | passou | VM |
| HA-030 | Cabo do primeiro link solto só no principal | ele continua no comando e usa o segundo link | passou | VM |
| HA-031 | Os dois links do principal soltos, com os do reserva bons | o reserva assume e a internet volta | passou | VM |
| HA-032 | A internet cai para os dois firewalls | ninguém troca | passou | VM |
| HA-033 | Cabo de sincronismo solto | não há dois principais, e a rede continua | passou | VM |
| HA-034 | Configuração alterada com o cabo de sincronismo solto | ela chega ao outro quando o cabo volta | passou | VM |
| HA-035 | Switch da rede local barra os anúncios entre os dois (multicast), com o cabo de sincronismo bom (R26) | só um fica principal, ou o painel diz a causa | passou | VM |
| HA-036 | O switch volta a passar os anúncios (R26) | o par se acerta sozinho em até 15 s | passou | VM |
| HA-037 | Bloqueio novo depois da troca de firewall (R01) | a conexão que veio do outro firewall também é cortada | passou | VM |
| HA-038 | Conexão cortada por um bloqueio antes da troca de firewall (R01) | continua cortada no outro | passou | VM |
| HA-039 | Principal da internet volta depois de uma troca de firewall, com a opção de trazer conexões (R16) | a conexão do reserva é encerrada também no firewall 2 | passou | VM |
| HA-040 | Link principal cai junto com a troca de firewall | a internet volta pelo segundo link no outro firewall | passou | VM |
| HA-041 | Regras, redirecionamento e NAT depois da troca | tudo vale igual no outro firewall | passou | VM |
| HA-042 | Regra criada no principal | vale no reserva em até 5 s, inclusive carregada | passou | VM |
| HA-043 | Regra, rota e redirecionamento apagados no principal (R30) | somem também do reserva, inclusive do que está carregado | passou | VM |
| HA-044 | Dez gravações seguidas no principal (R28) | o reserva termina igual, sem aviso falso | passou | VM |
| HA-045 | O que é próprio de cada firewall (R29) | IP e nome de cada um ficam diferentes depois de sincronizar | passou | VM |
| HA-046 | Configuração que o reserva não consegue aplicar | o principal avisa, e o reserva continua com a anterior | passou | VM |

## IP virtual

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| VI-001 | IP virtual da rede local trocado (R31) | o novo responde e o antigo some dos dois | passou | VM |
| VI-002 | Identificador do IP virtual trocado (R31) | um só firewall responde, e o antigo não fica preso | passou | VM |
| VI-003 | Segundo IP virtual na mesma rede | os dois respondem no mesmo firewall e mudam juntos | passou | VM |
| VI-004 | IP virtual desativado | ele some dos dois e os outros ficam | passou | VM |
| VI-005 | IP virtual em IPv6 na rede local | responde no principal e muda com ele | passou | VM |
| VI-006 | Rede local sabe na hora quem tem o IP virtual | o endereço físico do IP virtual muda em até 2 s depois da troca | passou | VM |
| VI-007 | IP virtual do link usado por um redirecionamento e pelo NAT ao mesmo tempo | entrada e saída usam o mesmo IP | passou | VM |
| VI-008 | NAT de saída manual com um segundo IP virtual do link | a conexão sobrevive à troca com esse IP | passou | VM |
| VI-009 | NAT de saída manual com o IP próprio de cada firewall | o painel avisa que as conexões caem na troca | passou | VM |
| VI-010 | Computador da rede local usando o mesmo IP do IP virtual | observa-se: a rede continua quando ele sai | passou | VM |
| VI-011 | Alta disponibilidade desligada no par | o firewall 1 fica sozinho com a internet funcionando, e o IP virtual sai do reserva | passou | VM |
| VI-012 | Dois IPs virtuais com o mesmo identificador na mesma rede | é recusado com explicação ("mesmo VRID") | passou | VM |
| VI-013 | Par com segredo curto | é recusado com explicação ("32 caracteres") | passou | VM |
| VI-014 | Par sem o endereço de sincronismo do outro | é recusado com explicação ("sincronização") | passou | VM |
| VI-015 | IP virtual numa interface que não existe | é recusado com explicação ("não existe") | passou | VM |
| VI-016 | IP virtual com identificador 0 | é recusado com explicação ("mínimo") | passou | VM |

## VPN WireGuard

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| WG-001 | Pessoa conecta de casa | abre o servidor da rede local, que vê o endereço dela na VPN; o painel e o SSH do firewall ficam fechados até alguém permitir | passou | VM |
| WG-002 | Pessoa conecta pelo IP do segundo link, que não é o de saída | a resposta sai pelo mesmo link e a VPN funciona | passou | VM |
| WG-003 | Duas pessoas conectadas ao mesmo tempo | cada uma com seu endereço, e uma acha a outra | passou | VM |
| WG-004 | Pessoa manda toda a internet pela VPN | o site vê o IP do escritório | passou | VM |
| WG-005 | VPN ligada sem nenhuma regra que a libere | ela conecta e não chega à rede local | passou | VM |
| WG-006 | Regra libera da VPN só um servidor e uma porta | o resto da rede local fica fechado para ela | passou | VM |
| WG-007 | Pessoa bloqueada na VPN enquanto usa um sistema (R01) | a conexão aberta dela cai, e a da outra pessoa continua | passou (falhava antes) | VM |
| WG-008 | Dispositivo apagado enquanto está conectado | ele perde o acesso na hora, e o outro não percebe | passou | VM |
| WG-009 | Dispositivo desligado no painel e ligado de novo | volta a conectar sem refazer nada no aparelho | passou | VM |
| WG-010 | Dispositivo novo criado com gente conectada | ninguém cai | passou | VM |
| WG-011 | Regra comum gravada com gente na VPN (R45) | ninguém cai | passou | VM |
| WG-012 | Pessoa troca de rede com a VPN ligada, do Wi-Fi para o 4G | o sistema aberto continua | passou | VM |
| WG-013 | Chave de outra pessoa ou inventada | não conecta | passou | VM |
| WG-014 | Chave certa com a segunda chave (compartilhada) errada | não conecta | passou | VM |
| WG-015 | Pessoa usa dentro da VPN o endereço de outra | nada passa | passou | VM |
| WG-016 | Filial ligada à matriz | um computador de cada lado abre o outro, com o endereço verdadeiro | passou | VM |
| WG-017 | Filial que só espera a matriz chamar | a matriz abre o túnel sozinha | passou | VM |
| WG-018 | Internet principal cai com a filial ligada (R39) | o túnel passa para o segundo link em até 20 s | passou | VM |
| WG-019 | Internet principal volta com a filial ligada (R39) | o túnel volta para o link principal | passou (falhava antes) | VM |
| WG-020 | Filial fica fora do ar por um tempo e volta com outro IP (R38) | o túnel volta sozinho pelo nome dela | passou (falhava antes) | VM |
| WG-021 | Nome da filial ainda não existe no DNS quando o túnel é criado | a configuração é aceita, e ele conecta quando o nome aparece | passou | VM |
| WG-022 | Túnel usado por mais de dois minutos, com troca de chaves no meio (R42) | nada se perde na troca | passou | VM |
| WG-023 | Porta do WireGuard trocada no painel | a porta velha fecha e a nova atende | passou | VM |
| WG-024 | WireGuard removido | a interface e as rotas somem, e a rede do outro lado não vaza para a internet | passou | VM |
| WG-025 | Filial fora do ar | o tráfego para a rede dela não sai pela internet, e o painel avisa | passou | VM |
| WG-026 | Arquivo grande pela VPN | passa inteiro, sem travar no tamanho dos pacotes | passou | VM |
| WG-027 | Redirecionamento da internet para um servidor da filial, pela VPN | o visitante chega ao servidor da filial | passou | VM |
| WG-028 | Dois túneis WireGuard, um de pessoas e um da filial | os dois funcionam e cada um tem suas regras | passou | VM |

## VPN OpenVPN

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| OV-001 | Pessoa conecta de casa por UDP | abre o servidor da rede local com o endereço fixo dela | passou | VM |
| OV-002 | Pessoa conecta por TCP na porta 443 | funciona onde o Wi-Fi do hotel só deixa navegar | passou | VM |
| OV-003 | Pessoa conecta pelo IP do segundo link | funciona, sem mudar a saída do escritório | passou | VM |
| OV-004 | Servidor OpenVPN sem lista de redes | toda a internet da pessoa passa pelo escritório | passou | VM |
| OV-005 | Certificado revogado com a pessoa conectada | ela cai e não volta, e a outra continua | passou | VM |
| OV-006 | Regra comum gravada com gente na OpenVPN (R45) | ninguém cai | passou | VM |
| OV-007 | Outra VPN criada com gente na OpenVPN (R45) | ninguém cai | passou | VM |
| OV-008 | Link principal cai com a pessoa conectada por ele, e o arquivo dela tem os dois IPs (R44) | ela reconecta sozinha pelo segundo link | passou | VM |
| OV-009 | Certificado de outra autoridade | não entra | passou | VM |
| OV-010 | Servidor OpenVPN morre | volta sozinho e a pessoa reconecta | passou | VM |
| OV-011 | Arquivo grande pela OpenVPN | passa inteiro | passou | VM |
| OV-012 | OpenVPN removida | a porta fecha e a interface some | passou | VM |
| OV-013 | Firewall ligado à VPN da empresa de monitoramento | o firewall e a rede dela se alcançam | passou | VM |
| OV-014 | Empresa de monitoramento alcança só o que a regra libera | o resto fica fechado para ela | passou | VM |
| OV-015 | Link principal cai com a VPN de monitoramento ligada | ela reconecta pelo segundo link em até 30 s | passou | VM |
| OV-016 | Link principal volta com a VPN de monitoramento ligada | ela continua funcionando | passou | VM |
| OV-017 | VPN de monitoramento presa ao segundo link | ela sai por ele, com a internet do escritório no primeiro | passou | VM |
| OV-018 | Servidor de monitoramento reinicia | a VPN volta sozinha | passou | VM |
| OV-019 | Servidor de monitoramento manda desviar toda a internet do cliente | o firewall ignora e continua saindo pelo link dele | passou | VM |
| OV-020 | Servidor de monitoramento desligado | o painel avisa, e o resto da rede não sente | passou | VM |

## VPN IPsec

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| IP-001 | Túnel IPsec com a filial | cada lado abre o outro, com o endereço verdadeiro | passou | VM |
| IP-002 | A filial é quem chama | o túnel sobe do mesmo jeito | passou | VM |
| IP-003 | Filial com equipamento antigo (AES-256, SHA-256 e grupo 14) | conecta com a opção de compatibilidade | passou | VM |
| IP-004 | Equipamento antigo sem a opção de compatibilidade | não conecta, e o painel avisa | passou | VM |
| IP-005 | Senha do túnel errada | não conecta, e nada vaza para a internet | passou | VM |
| IP-006 | Filial reinicia o equipamento | o túnel volta sozinho em até 40 s | passou (falhava antes) | VM |
| IP-007 | Filial sem internet por um minuto (R41) | o túnel volta sozinho quando ela volta | passou | VM |
| IP-008 | Troca de chaves pedida pela filial com tráfego (R42) | nenhuma resposta se perde | passou | VM |
| IP-009 | Troca de chaves pedida pelo ARGOS com tráfego (R42) | nenhuma resposta se perde | passou | VM |
| IP-010 | Regra comum gravada com o IPsec no ar (R45) | o túnel não cai | passou | VM |
| IP-011 | Um de dois túneis IPsec apagado (R46) | o outro continua sem cair | passou | VM |
| IP-012 | IP do link trocado com o IPsec no ar (R43) | o túnel volta usando o IP novo | passou | VM |
| IP-013 | Bloqueio na VPN com uma conexão aberta (R01) | a conexão cai, e o túnel continua | passou (falhava antes) | VM |
| IP-014 | Arquivo grande pelo IPsec | passa inteiro | passou | VM |
| IP-015 | O próprio firewall fala com a filial | ele usa um endereço da rede local, que o outro lado aceita | passou | VM |
| IP-016 | Link do IPsec cai, com outro link bom | o tráfego da filial não sai aberto pelo outro link | passou | VM |
| IP-017 | Link do IPsec volta depois de cair (R40) | o túnel volta por ele sozinho | passou | VM |
| IP-018 | WireGuard, OpenVPN e IPsec ao mesmo tempo | os três funcionam juntos | passou | VM |

## VPNs em conjunto

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| VN-001 | Dois dispositivos com o mesmo endereço na VPN | é recusada com explicação ("dois dispositivos"), e a rede continua | passou | VM |
| VN-002 | Dois dispositivos com a mesma chave | é recusada com explicação ("mesma chave"), e a rede continua | passou | VM |
| VN-003 | Dispositivo com endereço de fora da rede da VPN | é recusada com explicação ("dentro de"), e a rede continua | passou | VM |
| VN-004 | Rede da filial igual à rede local | é recusada com explicação ("já é local"), e a rede continua | passou | VM |
| VN-005 | Rede da filial que é a internet inteira | é recusada com explicação ("internet inteira"), e a rede continua | passou | VM |
| VN-006 | Mesma rede remota em duas VPNs | é recusada com explicação ("já é alcançada"), e a rede continua | passou | VM |
| VN-007 | Dois túneis IPsec para o mesmo lugar | é recusada com explicação ("já existe um túnel"), e a rede continua | passou | VM |
| VN-008 | IPsec com redes IPv4 de um lado e IPv6 do outro | é recusada com explicação ("só IPv4 ou só IPv6"), e a rede continua | passou | VM |
| VN-009 | OpenVPN com o certificado de uma pessoa e a chave de outra no servidor | é recusada com explicação ("não combinam"), e a rede continua | passou | VM |
| VN-010 | Duas VPNs na mesma porta | é recusada com explicação ("porta"), e a rede continua | passou | VM |

## VPN com dois firewalls

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| HV-001 | Firewall reserva parado, com VPNs configuradas (R32) | só o ativo mantém túneis: no reserva não há interface nem programa de VPN | passou | VM |
| HV-002 | Troca planejada com o IPsec no ar (R32) | o outro firewall assume o túnel em até 15 s, com o mesmo IP | passou | VM |
| HV-003 | Firewall principal perde a energia com o IPsec no ar (R32) | o túnel volta pelo outro em até 40 s, sem ninguém mexer na filial | passou | VM |
| HV-004 | Pessoa no WireGuard durante uma troca planejada | o sistema aberto dela continua, sem reconectar | passou | VM |
| HV-005 | Pessoa no WireGuard quando o principal perde a energia | ela volta a trabalhar em até 25 s sem tocar em nada | passou | VM |
| HV-006 | Filial no WireGuard quando o principal perde a energia e volta (R27) | o túnel acompanha o firewall ativo na ida e na volta | passou | VM |
| HV-007 | Pessoa na OpenVPN quando o principal perde a energia | o aparelho reconecta sozinho no outro firewall, com o mesmo endereço | passou | VM |
| HV-008 | VPN da empresa de monitoramento durante uma troca | o novo ativo chama o servidor em até 20 s, e o antigo desliga a dele | passou | VM |
| HV-009 | VPN criada no principal | o reserva já a tem pronta para assumir, com as mesmas chaves | passou | VM |
| HV-010 | Dispositivo de VPN apagado, e o firewall troca depois (R30) | ele não entra pelo outro firewall | passou | VM |
| HV-011 | Link principal cai e, com ele fora, o firewall troca | o WireGuard da filial continua pelo segundo link no outro firewall | passou | VM |

## Banda

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| BW-001 | Banda sem nenhuma configuração | nada é segurado | passou | VM |
| BW-002 | Link com velocidade informada, um computador baixando | usa a velocidade inteira do link | passou | VM |
| BW-003 | Link com velocidade informada, um computador enviando | respeita a velocidade de envio | passou | VM |
| BW-004 | Baixar e enviar ao mesmo tempo | um não atrapalha o outro | passou | VM |
| BW-005 | Dois computadores baixando | cada um fica com metade | passou | VM |
| BW-006 | Um computador com 12 downloads e outro com 1 | a divisão continua meio a meio | passou | VM |
| BW-007 | Um computador enviando com 12 conexões e outro com 1 | a divisão continua meio a meio | passou | VM |
| BW-008 | Rede local para a DMZ com o link limitado | tráfego interno não é segurado | passou | VM |
| BW-009 | Só o primeiro link com velocidade, e uma regra manda pelo segundo | o segundo não é segurado | passou | VM |
| BW-010 | Dois links com velocidades diferentes | cada um respeita a sua | passou | VM |
| BW-011 | Limite para um computador | ele fica no limite e o outro não | passou | VM |
| BW-012 | Limite de envio para um computador | ele fica no limite e o outro não | passou | VM |
| BW-013 | Limite para um computador que abre 20 downloads | a soma respeita o limite | passou | VM |
| BW-014 | Limite para uma rede inteira | cada endereço tem o seu limite, e não um para todos | passou | VM |
| BW-015 | Limite da rede com um computador que tem outro maior | vale o mais específico | passou | VM |
| BW-016 | Limite por aparelho com um download em cada link (R09) | a soma dos dois links respeita o limite, e não o dobro | passou | VM |
| BW-017 | Limite por aparelho com dois links somados, nos dois sentidos (R09) | baixar soma 4 Mbit/s e enviar soma 2 Mbit/s | passou | VM |
| BW-018 | Aparelho limitado abrindo a DMZ | o limite é só da internet | passou | VM |
| BW-019 | Limite em IPv6 | vale para o endereço IPv6 do computador | passou | VM |
| BW-020 | Limite junto com a velocidade do link | o limitado fica no dele e o outro usa o que sobra | passou | VM |
| BW-021 | Classe com prioridade disputando com a que tem menos | a prioritária passa na frente e a outra não para | passou | VM |
| BW-022 | Classe com prioridade, enviando | a prioritária passa na frente e a outra não para | passou | VM |
| BW-023 | Classe prioritária parada | a outra usa o link todo | passou | VM |
| BW-024 | Classe com teto | ela não passa do teto, mesmo com o link livre | passou | VM |
| BW-025 | Classe padrão para o que não tem regra | o resto do tráfego respeita o teto dela | passou | VM |
| BW-026 | Classe desligada | a regra que a usa continua liberando, sem teto | passou | VM |
| BW-027 | Visitante baixando de um servidor publicado | respeita a velocidade de envio do link | passou | VM |
| BW-028 | Limite mudado com um download em andamento | o download passa para a velocidade nova sem cair | passou | VM |
| BW-029 | Velocidade do link mudada com um download em andamento | o download passa para a velocidade nova sem cair | passou | VM |
| BW-030 | Regra comum gravada com limites ativos | o limite continua valendo | passou | VM |
| BW-031 | Link principal cai com limite por aparelho | o limite vale também no segundo link | passou | VM |
| BW-032 | Controle de banda desligado | tudo volta à velocidade normal e nada sobra no sistema | passou | VM |
| BW-033 | Alguém enchendo o link enquanto outro joga ou fala | o tempo de resposta do outro fica abaixo de 60 ms | passou | VM |
| BW-034 | Cem limites de uma vez | a configuração entra em menos de 10 s e o limite vale | passou | VM |
| BW-035 | Garantias das classes somando mais de 100% | é recusado com explicação ("100%") e nada muda na rede | passou | VM |
| BW-036 | Classe com garantia maior que o teto | é recusado com explicação ("acima do máximo") e nada muda na rede | passou | VM |
| BW-037 | Velocidade de link para a rede local | é recusado com explicação ("link") e nada muda na rede | passou | VM |
| BW-038 | Limite para uma rede grande demais | é recusado com explicação ("1024") e nada muda na rede | passou | VM |
| BW-039 | Regra que usa uma classe que não existe | é recusado com explicação ("não existe") e nada muda na rede | passou | VM |

## IPv6

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| V6-001 | Site em IPv4 e em IPv6 ao mesmo tempo | os dois abrem, cada um com seu endereço de saída | passou | VM |
| V6-002 | Link principal cai por inteiro, com IPv6 fixo nos dois links | o IPv6 passa para o segundo link e continua abrindo sites | passou (falhava antes) | VM |
| V6-003 | Link principal volta, com IPv6 fixo nos dois links | o computador volta a sair com o próprio endereço | passou (falhava antes) | VM |
| V6-004 | Só o IPv6 do principal cai | o IPv6 vai pelo segundo link e o IPv4 fica no primeiro | passou (falhava antes) | VM |
| V6-005 | Só o IPv4 do principal cai, com um download em IPv6 | o download em IPv6 não cai | passou | VM |
| V6-006 | Nenhum link com IPv6 funcionando | o computador é avisado na hora de que não há caminho, e o IPv4 funciona | passou | VM |
| V6-007 | Conexão IPv6 aberta quando o link dela cai | ela é encerrada e a nova sai pelo outro link, sem ficar pendurada | passou (falhava antes) | VM |
| V6-008 | Opção de trazer as conexões de volta, em IPv6 (R16) | a conexão que ficou no segundo link é encerrada quando o primeiro volta | passou (falhava antes) | VM |
| V6-009 | Regra manda um computador pelo segundo link IPv6 | ele sai com o endereço do segundo link e os outros não mudam | passou (falhava antes) | VM |
| V6-010 | Servidor publicado pelo IPv6 do segundo link | a resposta volta pelo mesmo link | passou | VM |
| V6-011 | NAT de saída em IPv6 criado à mão para o primeiro link, no modo automático | ele vale, e o IPv4 continua automático | passou (falhava antes) | VM |
| V6-012 | Rede local com endereços IPv6 internos (fd00::), sem prefixo da operadora | sai para a internet pelo endereço do link, com NAT de saída | passou (falhava antes) | VM |
| V6-013 | Bloqueio de todo o ICMP da rede local | o IPv6 continua funcionando: a descoberta de vizinhos não é cortada | passou | VM |
| V6-014 | Firewall sem nenhuma regra liberando nada | o computador ainda acha o roteador IPv6, e nada mais passa | passou | VM |
| V6-015 | Caminho com pacotes menores na internet (MTU 1280) | o download em IPv6 não trava: o aviso de tamanho chega ao computador | passou | VM |
| V6-016 | Pacote IPv6 dividido em pedaços | passa inteiro | passou | VM |
| V6-017 | Rastreio de rota em IPv6 | o firewall aparece como primeiro salto | passou | VM |
| V6-018 | Porta UDP fechada no servidor da internet, em IPv6 | o aviso de porta fechada chega ao computador | passou | VM |
| V6-019 | Endereço temporário de privacidade trocado durante uma conexão | a aberta continua com o antigo e a nova usa o novo | passou | VM |
| V6-020 | Bloqueio pela rede /64 | vale para qualquer endereço que o computador invente nela | passou | VM |
| V6-021 | Bloqueio feito só pelo IPv4 de um computador | o IPv6 dele continua aberto: o manual precisa dizer | passou | VM |
| V6-022 | Computadores com IPv6 público, vistos da internet | ninguém de fora alcança, nem por ping | passou | VM |
| V6-023 | Painel e SSH pelo IPv6 da internet | fechados | passou | VM |
| V6-024 | Painel e SSH pelo IPv6 da rede local | abrem | passou | VM |
| V6-025 | DMZ tentando a rede local em IPv6 | barrada, e a rede local entra na DMZ | passou | VM |
| V6-026 | Limite de conexões por computador, em IPv6 | cada endereço tem sua conta | passou | VM |
| V6-027 | Firewall religado | o IPv6 volta com as mesmas regras, sem ninguém mexer | passou | VM |
| V6-028 | Dois links IPv6 no mesmo nível, com NAT de saída nos dois | todas as conexões abrem e os dois links são usados | passou (falhava antes) | VM |
| V6-029 | NAT 1:1 em IPv6 | de fora chega ao servidor, e ele sai com o endereço de fora | passou | VM |
| V6-030 | Aplicar uma regra com o IPv6 em uso | download em IPv6 não cai e a rota IPv6 não pisca | passou | VM |
| V6-031 | IPv6 desligado nas interfaces | o IPv4 segue normal e nada passa em IPv6 | passou | VM |
| V6-032 | Pessoa conecta no WireGuard pelo IPv6 do escritório | a VPN funciona sobre IPv6 | passou | VM |
| V6-033 | Rede IPv6 da filial pela VPN | os dois lados se alcançam em IPv6 | passou | VM |
| V6-034 | Túnel IPsec com redes IPv6 dos dois lados | os dois lados se alcançam em IPv6 por dentro do túnel IPv4 | passou | VM |
| V6-035 | Rede local pedindo prefixo a um link sem IPv6 automático | é recusado com explicação ("não existe") | passou | VM |
| V6-036 | Duas redes com a mesma parte do prefixo | é recusado com explicação ("mesma parte") | passou | VM |
| V6-037 | IPv6 automático na rede local | é recusado com explicação ("automático") | passou | VM |
| V6-038 | Link com roteador IPv6 anunciado, numa interface sem IPv6 automático | é recusado com explicação ("não existe") | passou | VM |
| V6-039 | Endereço IPv6 com texto escondido depois do % | é recusado com explicação ("inválid") | passou | VM |
| V6-040 | Parte do prefixo acima de 255 | é recusado com explicação ("255") | passou | VM |
| V6-041 | Teste do link IPv6 apontando para um endereço IPv4 | é recusado com explicação ("versões de IP") | passou | VM |

## Links por DHCP

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| DH-001 | Modem do link principal desliga e volta dando outro IP (R20) | o link se recupera sozinho com o IP novo, e a rede volta a sair por ele | passou | VM |
| DH-002 | Cabo do modem volta 30 s antes de ele começar a dar IP (R20) | o link espera e entra sozinho em até 60 s depois | passou | VM |
| DH-003 | Cabo do modem oscilando dez vezes seguidas (R20) | o link termina com um só IP, e entra em uso na hora se for o único que restou | passou | VM |
| DH-004 | Falta luz nos dois modems e o segundo volta primeiro (R20) | a rede sai pelo segundo e depois passa ao principal | passou | VM |
| DH-005 | Dois links por DHCP renovando (R22) | nenhum pacote de um link aparece na operadora do outro | passou | VM |
| DH-006 | Operadora troca o IP do link sem derrubar o cabo | o firewall passa ao IP novo na renovação, e a rede continua saindo | passou | VM |
| DH-007 | Dois modems iguais, os dois dando a rede 192.168.0.0/24 | os dois links ficam no ar e um assume quando o outro cai | passou | VM |
| DH-008 | Operadora dá um IP compartilhado (100.64.0.0/10) e há um redirecionamento (R15) | o painel explica que as conexões não vão chegar e o que pedir | passou | VM |

## DNS e nomes com dois firewalls

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| DN-001 | Firewall principal perde a energia com a rede usando o DNS dele (R36) | nomes e filtro voltam pelo outro em até 10 s, cada grupo com as suas regras | passou | VM |
| DN-002 | Pausa do bloqueio feita 3 s antes de o firewall cair (R37) | o outro firewall respeita a pausa | passou | VM |
| DN-003 | Site liberado 3 s antes de o firewall cair (R37) | a liberação já vale no outro | passou | VM |
| DN-004 | Site bloqueado com o firewall reserva desligado, que depois assume (R37) | ele recebe o bloqueio ao voltar, antes de precisar dele | passou | VM |
| DN-005 | Pergunta feita direto ao firewall reserva (R36) | ele já responde com o mesmo filtro, sem esperar a troca | passou | VM |
| DN-006 | 10 mil consultas pelo IP virtual: antes, durante e depois de trocar de firewall (R34) | nenhuma fica sem resposta para um computador que repete a pergunta, como todos fazem | passou | VM |
| DN-007 | 20 gravações seguidas com computadores consultando nomes (R34) | nenhuma consulta fica sem resposta | passou | VM |
| DN-008 | Link principal cai com a rede consultando nomes novos | os nomes continuam abrindo pelo segundo link em até 8 s | passou | VM |
| DN-009 | Grupo com IPs e nomes, e um dos nomes não existe (R04) | os IPs e os nomes bons valem, e o painel aponta o nome ruim | passou | VM |
| DN-010 | Grupo com nomes e o firewall troca (R04) | o outro firewall já conhece os endereços, mesmo com os servidores de nomes fora do ar | passou | VM |

## Entrada do segundo firewall

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| PR-001 | Segundo firewall entra pelo código (R35) | recebe a configuração e vira reserva em até 30 s, sem ninguém digitar IPs | passou | VM |
| PR-002 | Código digitado errado (R35) | é recusado com explicação, e nada muda no segundo firewall | passou | VM |
| PR-003 | Mesmo código usado de novo por outra máquina (R35) | não serve | passou | VM |
| PR-004 | Endereço do primeiro firewall errado (R35) | o painel diz que não achou, em até 10 s | passou | VM |
| PR-005 | Segundo firewall sem uma das placas do primeiro (R35) | a entrada é recusada dizendo a placa, e ele volta a ser o que era | passou | VM |

## Edição, nomes, IP público e DDNS

| Nº | Situação | Esperado | Resultado | Onde |
|---|---|---|---|---|
| DV-001 | Várias regras apagadas de uma vez (R02) | as que ficam continuam na mesma ordem | passou | VM |
| DV-002 | Regra criada no topo da lista (R02) | ela vale primeiro e as outras não trocam de lugar | passou | VM |
| DV-003 | Regra arrastada do fim para o meio (R02) | só ela muda de lugar | passou | VM |
| DV-004 | Apagar regras de uma interface (R02) | a ordem das regras da outra não muda | passou | VM |
| DV-005 | Nome de um grupo em uso trocado (R05) | as regras continuam valendo e a conexão aberta não cai | passou | VM |
| DV-006 | Grupo apagado enquanto uma regra ainda o usa (R05) | é recusado com explicação ("não existe") e nada muda na rede | passou | VM |
| DV-007 | Grupo de portas apagado enquanto uma regra ainda o usa (R05) | é recusado com explicação ("não existe") e nada muda na rede | passou | VM |
| DV-008 | Conteúdo de um grupo mudado, com três regras que o usam (R07) | as três passam a valer para o computador novo na mesma gravação | passou | VM |
| DV-009 | Regras com nomes que são palavras do filtro de pacotes: accept, drop, table... (R06) | carregam e cada uma vale | passou | VM |
| DV-010 | Grupos com nomes que são palavras do filtro de pacotes (R06) | carregam e cada um vale | passou | VM |
| DV-011 | Interfaces chamadas any, drop e table (R06) | carregam e a internet funciona | passou | VM |
| DV-012 | Nome de regra com aspas, acentos, quebra de comando e símbolos (R06) | carrega como simples texto, e nada é executado | passou | VM |
| DV-013 | Nome interno de regra com ponto e vírgula (R06) | é recusado com explicação ("formato inválido") e nada muda na rede | passou | VM |
| DV-014 | Grupo que mistura portas e endereços (R06) | é recusado com explicação ("porta inválida") e nada muda na rede | passou | VM |
| DV-015 | Protocolo inventado (R06) | é recusado com explicação ("protocolo inválido") e nada muda na rede | passou | VM |
| DV-016 | Endereço com máscara escrita errada (R06) | é recusado com explicação ("valor inválido") e nada muda na rede | passou | VM |
| DV-017 | Redirecionamento num link sem IP público, atrás de outro roteador (R15) | o painel diz a causa e o que fazer, e só daquele link | passou (falhava antes) | VM |
| DV-018 | Link sem IP público e nada publicado nele (R15) | não aparece aviso à toa | passou | VM |
| DV-019 | Redirecionamento num link com IP público (R15) | não aparece aviso | passou | VM |
| DV-020 | Link atrás de outro roteador e o serviço que diz o IP público sem responder (R23) | o DDNS não publica o IP privado, e avisa uma vez | passou | VM |
| DV-021 | Alguém no caminho responde um IP privado como se fosse o público (R23) | o DDNS não publica, e avisa | passou (falhava antes) | VM |
| DV-022 | O IP público fica conhecido só depois (R23) | o DDNS publica assim que souber, sem ninguém mexer | passou | VM |
| DV-023 | Link principal cai, volta, e o DDNS está ligado (R24) | o nome vai para o IP do segundo link e depois volta ao do primeiro, uma vez cada | passou | VM |
| DV-024 | Dois nomes, um preso a cada link, e o segundo link cai (R24) | nenhum dos nomes passa para o IP do outro link | passou | VM |
| DV-025 | Dois firewalls com DDNS, e o reserva vê um link que o ativo não vê (R24) | só o ativo publica | passou | VM |
