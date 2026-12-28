# Testes de uso distraído

Um robô e casos escritos à mão usam o painel como uma pessoa distraída: aperta vários botões, sai sem salvar, desliga na hora errada, digita qualquer coisa.
O ARGOS passa quando avisa antes do estrago, volta sozinho ou deixa um jeito simples de recuperar. Contagem separada da bateria de 1000 testes.

## Como repetir

| O quê | Comando |
| --- | --- |
| Casos escritos (U01 a U28 e outros) | `node tests/ui/humano.mjs 8130` |
| Uma sequência do robô, pela semente | `VERBOSE=1 node tests/ui/robo.mjs 8131 SEMENTE 1` |
| Firefox, computador e celular | `node tests/ui/firefox.mjs 8140` e `node tests/ui/firefox.mjs 8140 390` |
| 5 milhões de registros | `ROWS=5000000 ONLY=U15 VERBOSE=1 node tests/ui/humano.mjs 8130` |
| Casos pesados em VMs | `PART=humano`, `PART=humano2` (cabos trocados) e `PART=energia` com `lab/lab.py turn NOME lab/test_all.sh NOME` |

O painel de teste usa a API e o motor de verdade, com a rede simulada. Só os casos em VMs mexem em rede e energia de verdade.

## Defeitos achados e corrigidos

| Situação | O que acontecia | Como ficou |
| --- | --- | --- |
| Esc ou X em janela preenchida, ou trocar de tela com ajuste pela metade | o que foi digitado sumia | pergunta antes |
| Restaurar revisão ou backup com alterações esperando | as alterações se perdiam | recusa e diz para aplicar ou descartar antes |
| Sessão vencida (U05) | perdia a tela e o que foi digitado | entra de novo sobre a mesma tela |
| Sair com uma alteração a caminho, ou apertar Sair duas vezes | erro na tela, e o rascunho antigo voltava | sai limpo |
| Aviso no canto da tela | cobria botões e recebia o clique | o clique passa por ele |
| Endereço do painel cortado ou inventado | tela em erro | abre a primeira tela |
| Mudar o IP do painel (U01) | não mostrava o endereço novo | mostra o endereço e os passos |
| Pausar e voltar várias vezes seguidas (U09) | a tela podia dizer "pausado" com o filtro ligado | tela e API iguais |
| Falha ao pausar | erro interno | diz o que houve |
| Registro ao vivo (U12) | desfazia a seleção do texto | espera a seleção terminar |
| Conexão que morre em silêncio, como após suspender (U18) | dizia "Ao vivo" e parava | religa sozinha em cerca de 15 s |
| Computador em outro fuso (U19) | mostrava a hora do computador | mostra sempre a hora do cartório |
| Clique na contagem de bloqueados (U22) | abria também os liberados | abre a mesma quantidade |
| Ordem dos IPs (U23) | ordem de texto | ordem de número |
| Lista de bloqueio repetida (U26) | era aceita | recusa e diz o nome da que já existe |
| Usuário de consulta (U28) | via o botão Editar como texto | não vê |
| Celular, com alteração em teste (U21) | a barra cobria o último botão | sobra espaço para rolar |
| Dupla: trocar a rede local e esquecer o IP virtual na antiga | nenhum aviso | avisa na revisão, antes de aplicar |
| Dupla: desligar a última rede local | erro sem explicação | diz que uma rede local precisa ficar ligada |
| Conexões de um aparelho, quando o sistema não responde | erro interno | diz para tentar de novo |
| "Carregar versão atual" com a sessão vencida | nada acontecia | diz o motivo |
| Energia cortada durante uma importação | a configuração voltava, mas nenhum nome de site era encontrado até reiniciar o serviço de DNS | os nomes voltam sozinhos |
| Energia cortada durante uma atualização | a versão antiga voltava, mas o ARGOS daquele firewall não ligava mais | desfaz ou termina, e liga |
| Energia cortada logo depois de instalar | o certificado voltava vazio: aquele firewall ficava sem painel e sem contato com o outro | vai para o disco na instalação e, se não abrir, é refeito |

Cada correção tem um teste que falha sem ela.

## Robô: quantidade e resultado

Cada sequência tem de 5 a 30 passos sorteados: uso normal, cliques repetidos, sair sem salvar, voltar no navegador, falta de energia, sessão vencida, duas abas, celular, dupla ou um firewall só, primeiro acesso, conta de consulta.
A semente repete a mesma sequência.

| Sementes | Versão testada | Sequências | Acusaram | Depois da análise |
| --- | --- | --- | --- | --- |
| 400001 a 401000, 500001 a 501000, 600001 a 601000 | f5ce2e0 | 3.000 | 51 | 4 defeitos do ARGOS, corrigidos; o resto era erro do robô ou do painel de teste. As 51 repetidas em 7c56885: 49 passam, 2 eram pressa do robô |
| 700001 a 700450 | 7c56885 | 450 | 3 | passam ao repetir: o computador estava carregado e a tela demorou |
| 800001 a 800450, só nas telas de sites, DHCP, sistema, serviços e pacotes | 7c56885 | 450 | 1 | passa ao repetir, mesmo motivo |

## Reclamações de usuários de outros produtos (U01 a U29)

| Item | Resultado | Onde é testado |
| --- | --- | --- |
| U01, U02, U04 a U19, U21, U22, U24 a U28 | passam | `tests/ui/humano.mjs`, com o número no nome |
| U03 senha esquecida | passa: um comando, sem perder configuração | `lab/test_core.sh`, em VM |
| U20 navegadores | Chrome e Firefox 162 passam; Safari e Edge não foram testados | `tests/ui/firefox.mjs` |
| U23 ordem dos IPs | passa | `tests/test_devices.py` |
| U29 segundo fator | passa | testes da API |

U15 e U16 com 5 milhões de linhas em cada registro: a tela mais lenta abriu em 0,12 s. A busca por um nome que existe levou 0,1 s, e por um que não existe, 0,85 s.
Com o mesmo computador sobrecarregado por outros testes, a tela mais lenta levou 0,74 s e a busca por um nome que não existe, 5,1 s.

## Casos pesados em VMs

| Caso | Resultado |
| --- | --- |
| Arquivo errado para importar ou restaurar: vazio, foto, planilha, XML cortado, outro XML, JSON de outra coisa | recusado com explicação, nada muda |
| Todas as regras apagadas e tudo bloqueado | o painel continua abrindo |
| Painel liberado só pela internet, ou em outra porta, sem confirmar | volta sozinho em 65 s |
| Placa da rede local desligada, sem confirmar | volta sozinho em 93 s |
| IP da rede local trocado, sem confirmar | volta sozinho em 5 minutos |
| Dupla: os dois firewalls mexidos no mesmo instante, 10 vezes | um vale e o outro diz em qual firewall mexer |
| Energia dos dois cortada em 5 momentos ao aplicar, 3 ao confirmar e 4 ao restaurar; só a do principal, 1 vez ao aplicar | volta com a configuração de antes ou a nova, sempre inteira, com internet e nomes |
| Energia dos dois cortada 2 s depois de importar | igual |
| Energia cortada de 0,3 a 1,2 s depois de importar | era defeito: em 6 de 8 cortes os nomes não voltavam. Corrigido: 14 de 14 passaram, 13 deles com os dois firewalls sem energia |
| Certificado do painel vazio em um firewall | refeito sozinho, e os dois voltam a se falar |
| Atualização pelo painel, energia cortada 3 vezes: no reserva em 4 s, no principal em 4 s e em 9 s | os dois terminam na mesma versão. Em 1 dos cortes a nova entrou; nos outros 2 voltou a antiga, e apertar Atualizar de novo funcionou |
| Atualização de um firewall só, energia cortada em 1, 8, 14 e 25 s, em duas rodadas | em 1 e 8 s volta a antiga, em 14 e 25 s a nova termina de entrar; sempre uma versão inteira, com internet, nomes e o painel dos dois firewalls |
| Cabos trocados no principal, as seis trocas entre rede local, internet, reserva e SYNC | era defeito em uma: com rede local e SYNC trocados, o principal ainda respondia pelo IP virtual e até 34 de 40 conexões falhavam. Corrigido: 20 de 20 abrem nas seis, e tudo volta com os cabos no lugar |
| SYNC ou reserva ligados no mesmo switch da rede local, ou os dois links no mesmo switch, nos dois firewalls | a rede continua, 20 de 20 |
| Um programa de fora come toda a memória do firewall | era defeito: o Linux podia travar antes de encerrar um programa, até 53 s sem internet. Corrigido: três vezes seguidas, no máximo 1,4 s |
| Um firewall só: cabos trocados e devolvidos, e placas no mesmo switch | com o cabo no lugar a rede volta sozinha; no mesmo switch ela não para |
| Dupla: IP da rede local trocado e ainda não confirmado | era defeito: os dois firewalls respondiam pelo mesmo endereço, e cerca de 1 em cada 4 ou 5 conexões novas falhava. Corrigido; a mesma prova passou |

Rodado em 5333f29; cabos em 028f6d6; energia na importação e na atualização em 3026c11 e 7430434, e a atualização de um firewall só repetida em dbb3816.

Se a energia cair durante a atualização e a versão antiga voltar, aperte Atualizar de novo.

## O que não foi testado

- Safari e Edge.
- Painel aberto por 48 horas seguidas. A conexão que morre em silêncio foi simulada.
- Suspensão de um computador de verdade.
- Energia cortada de verdade enquanto o Debian instala pacotes. O estado que o corte deixa foi simulado, e o instalador termina o serviço.
- Atualização cortada saindo da 0.2.1 publicada: o programa antigo ainda tem uma janela curta sem a proteção.
- Uma pessoa leiga de verdade usando o painel. Os cliques foram contados pelo teste.
