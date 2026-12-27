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
| Casos pesados em VMs | `PART=humano` e `PART=humano2` com `lab/lab.py turn NOME lab/test_all.sh NOME` |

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

