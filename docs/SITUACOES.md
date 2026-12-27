# Situações testadas

Versão testada: `d1c07ef`. Gerado por `lab/situations.py`, não edite à mão.

- **919 situações em código**, 919 passaram. Conferem as decisões e os arquivos que o ARGOS gera, sem rede de verdade.
- **83 verificações em máquinas virtuais** com Debian 13, 83 passaram. Usam os programas reais e tráfego real.

O número (P01 a P64) liga o teste à reclamação feita sobre outra ferramenta.

## Por reclamação

| Nº | Em código | Em VM | Falhas |
| --- | --- | --- | --- |
| P01 | 1 | 4 |  |
| P02 | 5 | 3 |  |
| P03 |  |  |  |
| P04 |  | 3 |  |
| P05 |  | 2 |  |
| P06 |  | 3 |  |
| P07 | 2 |  |  |
| P08 | 1 |  |  |
| P09 |  | 1 |  |
| P10 |  | 3 |  |
| P11 | 2 | 2 |  |
| P12 | 1 | 3 |  |
| P13 |  | 1 |  |
| P14 |  |  |  |
| P15 |  |  |  |
| P16 | 2 | 1 |  |
| P17 |  | 4 |  |
| P18 | 3 | 1 |  |
| P19 |  | 1 |  |
| P20 | 4 | 2 |  |
| P21 | 2 | 2 |  |
| P22 | 1 |  |  |
| P23 | 3 | 1 |  |
| P24 | 3 |  |  |
| P25 |  | 2 |  |
| P26 | 3 |  |  |
| P27 |  |  |  |
| P28 | 3 |  |  |
| P29 | 17 | 2 |  |
| P30 | 4 |  |  |
| P31 | 5 |  |  |
| P32 | 8 | 1 |  |
| P33 | 2 | 1 |  |
| P34 |  | 2 |  |
| P35 | 5 |  |  |
| P36 |  | 1 |  |
| P37 |  | 1 |  |
| P38 | 1 | 1 |  |
| P39 | 3 |  |  |
| P40 |  |  |  |
| P41 | 1 | 2 |  |
| P42 | 12 | 3 |  |
| P43 | 2 |  |  |
| P44 | 2 |  |  |
| P45 | 3 |  |  |
| P46 | 10 |  |  |
| P47 |  |  |  |
| P48 | 10 |  |  |
| P49 | 3 |  |  |
| P50 | 4 |  |  |
| P51 | 8 |  |  |
| P52 | 5 |  |  |
| P53 | 1 |  |  |
| P54 | 8 |  |  |
| P55 | 5 |  |  |
| P56 | 1 |  |  |
| P57 | 3 |  |  |
| P58 |  |  |  |
| P59 | 3 |  |  |
| P60 | 1 |  |  |
| P61 | 2 |  |  |
| P62 | 6 |  |  |
| P63 |  | 8 |  |
| P64 |  | 10 |  |

Linha vazia: não foi testada aqui.

## Limites conhecidos

- Os resultados em VM são com 2 GB de memória no firewall. Com 512 MB e o disco ocupado, o DNS quase parou de responder.
- Não houve rodada de 24 ou 72 horas seguidas (P14), nem comparação do uso de processador entre versões (P15).
- Grupo por MAC leva até uns 5 segundos depois de um IP novo e não funciona atrás de outro roteador, que esconde o MAC.
- Uma exceção escrita dentro de uma lista já baixada só passa a valer quando a lista for baixada de novo com alguma mudança.
- Acima de 1000 consultas de DNS por segundo de um só endereço, o excesso é ignorado e o administrador é avisado. Servidor que passe disso vai em "Aparelhos sem limite".
- Uma instalação que falha devolve endereços, rotas, DNS e serviços. Regras de firewall digitadas à mão, sem arquivo, não voltam.
- Em um link de 1 mega cheio por outros programas, nomes de sites podem demorar segundos ou falhar. O download das listas do próprio ARGOS deixa espaço.

## Listas de bloqueio

| Nº | Situação | Esperado | Resultado |
| --- | --- | --- | --- |
|  | hosts do Windows com fim de linha CRLF | domínio limpo | passou |
|  | hosts separado por tabulação | domínio entra | passou |
|  | hosts com vários nomes na mesma linha | todos entram | passou |
|  | hosts com IPv6 :: | domínio entra | passou |
|  | hosts com IPv6 ::1 | domínio entra | passou |
|  | hosts com o endereço curto 0 | domínio entra | passou |
|  | hosts apontando para 127.0.1.1 | domínio entra | passou |
|  | hosts apontando para um servidor de verdade | linha ignorada, não é bloqueio | passou |
|  | hosts com comentário no fim da linha | comentário descartado | passou |
|  | hosts com comentário de dois jogos da velha | domínio não se perde | passou |
|  | lista com localhost | localhost nunca é bloqueado | passou |
|  | lista com nome de máquina sem ponto | ignorado | passou |
|  | arquivo salvo no Bloco de Notas com BOM | a primeira linha não se perde | passou |
|  | arquivo com BOM antes de um comentário | comentário continua comentário | passou |
|  | domínio em maiúsculas | igual a minúsculas | passou |
|  | mesmo domínio repetido em três formatos | entra uma vez só | passou |
|  | domínio com ponto no fim | ponto removido | passou |
|  | domínio com ponto na frente | ponto removido | passou |
|  | curinga *. | vira o domínio, que já cobre os subdomínios | passou |
|  | curinga no meio do nome | ignorado | passou |
|  | domínio com acento | convertido para a forma da internet | passou |
|  | domínio com sublinhado | aceito | passou |
| P32 | rótulo com mais de 63 letras | ignorado | passou |
|  | nome com mais de 253 letras | ignorado | passou |
|  | dois pontos seguidos no nome | ignorado | passou |
|  | linha com endereço IPv4 solto | ignorado | passou |
|  | linha com endereço IPv6 solto | ignorado | passou |
|  | lista com final de domínio inteiro (com) | não bloqueia a internet | passou |
|  | lista com com.br | não bloqueia todos os sites brasileiros | passou |
| P30 | lista com gov.br e jus.br | não bloqueia o governo nem a Justiça | passou |
|  | lista com co.uk | não bloqueia um país | passou |
|  | domínio comum abaixo de com.br | entra normalmente | passou |
|  | regra \|\|domínio^ | entra | passou |
|  | regra \|\|domínio sem ^ | entra | passou |
|  | regra com $important | entra | passou |
|  | regra de golpe com $all | entra | passou |
|  | regra de golpe com $document | entra | passou |
|  | regra só para terceiros ($third-party) | ignorada, senão o próprio site cairia | passou |
|  | regra só para scripts | ignorada | passou |
|  | regra para um tipo de registro | ignorada | passou |
|  | regra de uma pasta do site | ignorada, o site não cai | passou |
|  | regra com curinga no meio | ignorada | passou |
|  | regra \|\|*.domínio^ | entra | passou |
|  | regra com endereço IP | ignorada | passou |
|  | regra com porta | ignorada | passou |
| P32 | expressão regular | ignorada | passou |
|  | regra de esconder elemento (##) | não bloqueia o site inteiro | passou |
|  | exceção de esconder elemento (#@#) | não bloqueia o site inteiro | passou |
|  | regra de esconder avançada (#?#) | não bloqueia o site inteiro | passou |
|  | regra de estilo (#$#) | não bloqueia o site inteiro | passou |
|  | regra de script (#%#) | não bloqueia o site inteiro | passou |
|  | exceção da própria lista | o nome sai do bloqueio | passou |
|  | exceção escrita antes do bloqueio | a ordem não importa | passou |
|  | exceção de um nome que não está na lista | nada muda | passou |
|  | exceção sem \|\| | não vira bloqueio | passou |
|  | cabeçalho [Adblock Plus] | ignorado | passou |
|  | formato dnsmasq address=/x/0.0.0.0 | entra | passou |
|  | formato dnsmasq address=/x/ | entra | passou |
|  | formato dnsmasq address=/x/# | entra | passou |
|  | formato dnsmasq local=/x/ | entra | passou |
|  | formato dnsmasq server=/x/ | entra | passou |
|  | formato dnsmasq com vários domínios | todos entram | passou |
|  | dnsmasq apontando para um servidor de verdade | ignorado | passou |
|  | dnsmasq encaminhando a outro DNS | ignorado | passou |
|  | formato unbound local-zone | entra | passou |
|  | formato unbound com refuse e ponto final | entra | passou |
|  | unbound com zona transparente | ignorado, não é bloqueio | passou |
|  | cabeçalho server: do unbound | ignorado | passou |
|  | formato RPZ CNAME . | entra | passou |
|  | formato RPZ com curinga | entra uma vez | passou |
|  | formato RPZ com IN e tempo | entra | passou |
|  | RPZ com exceção rpz-passthru | sai do bloqueio | passou |
|  | cabeçalho SOA e NS do RPZ | ignorado | passou |
|  | lista em CSV | ignorada | passou |
|  | lista de endereços completos (URL) | ignorada, não bloqueia o site por causa de uma página | passou |
|  | frase em texto comum | ignorada | passou |
|  | tentativa de injetar configuração | ignorada | passou |
| P32 | caractere nulo no meio do nome | ignorado | passou |
|  | página HTML no lugar da lista | nenhum domínio | passou |
|  | linhas vazias e espaços | ignorados | passou |
|  | comentário com ponto e vírgula | ignorado | passou |
|  | servidor da lista responde 404 | cópia antiga continua e o erro aparece | passou |
| P31 | servidor da lista responde 500 | cópia antiga continua | passou |
|  | servidor da lista responde 403 | cópia antiga continua | passou |
|  | lista chega vazia | cópia antiga continua | passou |
|  | lista vira página de login em HTML | cópia antiga continua | passou |
|  | lista só com comentários | cópia antiga continua | passou |
|  | conexão cai no meio do download | metade da lista não substitui a inteira | passou |
|  | servidor diz gzip e manda lixo | cópia antiga continua | passou |
|  | redirecionamento sem fim | desiste e guarda a cópia antiga | passou |
|  | redirecionamento para endereço inexistente | cópia antiga continua | passou |
|  | redirecionamento para um arquivo local | não lê arquivo do firewall | passou |
| P07 | lista maior que o limite de tamanho | download para e a antiga fica | passou |
| P07 | arquivo compactado que explode ao abrir | limite vale para o tamanho aberto | passou |
| P08 | lista com domínios demais | recusada, a memória do firewall não acaba | passou |
|  | lista baixada há pouco | não baixa de novo antes da hora | passou |
|  | lista vencida há uma hora | baixa sozinha | passou |
|  | relógio esteve meses adiantado e foi corrigido | a lista volta a atualizar sozinha | passou |
|  | arquivo da lista sumiu do disco | baixa de novo sem esperar o dia seguinte | passou |
|  | servidor diz que nada mudou (304) | não regrava nem recarrega o DNS | passou |
|  | 304 com o arquivo perdido | pede a lista inteira | passou |
|  | servidor publica versão nova | troca o conteúdo | passou |
|  | endereço da lista trocado e o novo falha | conteúdo do endereço antigo não fica valendo | passou |
|  | lista desligada no painel | arquivo apagado | passou |
|  | lista removida do painel | só o arquivo dela é apagado | passou |
| P31 | uma lista fora do ar e outra boa | a boa atualiza normalmente | passou |
|  | mesma falha todo dia | avisa uma vez só | passou |
|  | falha muda de motivo | avisa de novo | passou |
|  | lista volta depois da falha | erro some do painel | passou |
| P31 | lista fora do ar | espera 15 minutos antes de insistir | passou |
|  | registro de listas gravado em formato errado | recomeça e baixa | passou |
|  | registro de listas cortado por queda de luz | recomeça e baixa | passou |
|  | registro de listas de versão antiga, sem campos | completa e baixa | passou |
|  | registro de uma lista com valor sem sentido | recomeça e baixa | passou |
|  | lista compactada pelo servidor | aberta normalmente | passou |
|  | lista em codificação antiga (latin-1) | acentos não derrubam a leitura | passou |
|  | lista mudou de endereço (301) | segue para o novo | passou |
| P12 | disco cheio ao gravar a lista | a cópia antiga fica inteira e não sobra lixo | passou |
| P30 | lista de terceiros cresce dez vezes de um dia para o outro | aviso com os dois números, para conferir | passou |
| P30 | lista de terceiros quase esvazia | aviso | passou |
| P30 | lista cresce um pouco, como todo dia | nenhum aviso | passou |
| P32 | linha com três milhões de letras | pulada, o resto entra | passou |
| P31 | servidor da lista que goteja sem terminar | desiste no tempo limite e passa para a próxima | passou |
| P31 | servidor da lista só responde por IPv4 | tenta IPv6 e depois IPv4 | passou |
|  | grupo usa lista que nunca baixou | não derruba o DNS | passou |
|  | permissão do arquivo da lista | o serviço de DNS consegue ler | passou |
|  | procura do primeiro nome do índice | encontra | passou |
|  | procura do último nome do índice | encontra | passou |
|  | procura no índice com um só nome | encontra | passou |
|  | nome que é começo de outro | não confunde ads.com com ads.com.br | passou |
|  | nome maior que o listado | não confunde ads.com.br com ads.com | passou |
|  | nome antes de todos | não encontra | passou |
|  | nome depois de todos | não encontra | passou |
|  | índice vazio | não encontra e não falha | passou |
|  | índice com 50 mil nomes | encontra todos | passou |

## Sites e DNS

| Nº | Situação | Esperado | Resultado |
| --- | --- | --- | --- |
|  | site da lista digitado em maiúsculas | bloqueado | passou |
|  | site com ponto no final para tentar escapar | bloqueado | passou |
|  | subdomínio de cinco níveis de um site da lista | bloqueado | passou |
|  | site cujo nome termina igual ao bloqueado (badads.com) | abre, é outro site | passou |
|  | site bloqueado com .br no fim | abre, é outro site | passou |
|  | domínio pai de um item da lista | abre, só o filho está na lista | passou |
|  | filho listado de um pai livre | bloqueado | passou |
| P23 | site com acento bloqueado à mão | bloqueado na forma que o navegador envia | passou |
|  | bloqueio digitado com *. na frente | vale para o site e os subdomínios | passou |
|  | bloqueio de um final inteiro (.zip) | todo site .zip bloqueado | passou |
|  | bloqueio só de um subdomínio | o site principal abre | passou |
|  | consulta do nome raiz | respondida | passou |
|  | consulta reversa de endereço da rede | respondida | passou |
| P23 | nome com sublinhado (_ldap._tcp) | respondido | passou |
|  | site liberado que está na lista | abre | passou |
|  | subdomínio liberado de site bloqueado | abre só ele | passou |
|  | irmão do subdomínio liberado | continua bloqueado | passou |
|  | mesmo site liberado e bloqueado à mão | o liberado vence | passou |
|  | pai liberado e filho bloqueado à mão | o liberado vence | passou |
|  | site liberado dentro de um serviço bloqueado | só ele abre | passou |
|  | resto do serviço bloqueado | continua bloqueado | passou |
|  | site de golpe que alguém liberou por engano | bloqueado | passou |
|  | site na lista de golpes e na de anúncios | aparece como golpe | passou |
|  | perigo escrito à mão, liberado no grupo | bloqueado | passou |
|  | perigo escrito à mão em grupo sem filtro | abre, o grupo não é filtrado | passou |
|  | lista de golpes que o grupo não usa | não vale para ele | passou |
|  | lista marcada no grupo e desligada em geral | não bloqueia | passou |
| P28 | grupo restrito em site liberado | abre | passou |
| P28 | grupo restrito em site comum | bloqueado | passou |
|  | grupo restrito em nome parecido com o liberado | bloqueado | passou |
|  | grupo restrito em nome colado ao liberado | bloqueado | passou |
|  | grupo restrito e nome próprio da empresa | abre | passou |
|  | grupo restrito e domínio do servidor interno | abre | passou |
|  | grupo restrito sem nenhum site liberado | nada abre | passou |
|  | grupo restrito e verificação de certificado | bloqueada até ser liberada | passou |
|  | grupo restrito que liberou o Google com busca segura | vai para a busca segura | passou |
|  | grupo restrito com site também na lista de anúncios | liberado vence | passou |
|  | nome interno sem ponto no grupo restrito | bloqueado | passou |
| P28 | computador fora de qualquer grupo | vale o grupo Todos | passou |
|  | endereço único dentro de uma rede com outro grupo | vale o do endereço | passou |
|  | mesma situação com os grupos em outra ordem | a ordem não muda o resultado | passou |
|  | meia rede num grupo e a rede inteira em outro | vale a parte menor | passou |
|  | grupo desligado | seus computadores voltam para Todos | passou |
|  | grupo por IPv6 | vale para o endereço IPv6 | passou |
|  | grupo só com IPv4 e consulta por IPv6 | vale o grupo Todos | passou |
|  | grupo que cobre tudo (0.0.0.0/0) | vence o grupo Todos | passou |
|  | dois grupos com listas diferentes | cada um com a sua | passou |
|  | computador da VPN em faixa privada | filtrado como os outros | passou |
|  | sala remota com IP público autorizado | filtrada | passou |
| P26 | WhatsApp bloqueado e WhatsApp Web | bloqueado | passou |
|  | Instagram bloqueado e Facebook livre | o Facebook abre | passou |
|  | YouTube bloqueado e Google livre | a busca do Google abre | passou |
| P26 | YouTube bloqueado e endereço dos vídeos | bloqueado | passou |
| P26 | X bloqueado | o antigo twitter.com também | passou |
|  | X bloqueado e site com x no nome (netflix.com) | abre | passou |
|  | acesso remoto AnyDesk bloqueado | bloqueado | passou |
|  | apostas bloqueadas | bloqueado | passou |
|  | inteligência artificial bloqueada | bloqueado | passou |
|  | mesmo site bloqueado por serviço e à mão | bloqueado | passou |
| P24 | Firefox procurando DNS próprio | avisado para usar o da rede | passou |
| P24 | iPhone com Relay Privado | bloqueado, volta ao DNS da rede | passou |
|  | DNS criptografado liberado nas opções | abre | passou |
| P24 | DNS criptografado para o grupo sem filtro | abre | passou |
|  | site da Cloudflare que não é DNS | abre | passou |
|  | busca segura no Google do Brasil | vai para a versão segura | passou |
|  | busca segura e outros serviços do Google | e-mail abre normal | passou |
|  | busca segura no YouTube | modo restrito | passou |
|  | busca segura com o YouTube bloqueado | continua bloqueado | passou |
|  | busca segura com o Google na lista | continua bloqueado | passou |
|  | busca segura e Google liberado à mão | segue na versão segura | passou |
|  | busca segura só no grupo das crianças | os outros têm a busca comum | passou |
|  | busca segura no Bing | vai para a versão segura | passou |
| P16 | nome próprio igual a um site da lista | o nome da empresa vence | passou |
|  | nome próprio desligado | volta a valer a lista | passou |
| P16 | nome próprio dentro de um domínio bloqueado | só ele abre | passou |
|  | vizinho do nome próprio em domínio bloqueado | continua bloqueado | passou |
| P22 | apelido (CNAME) próprio para site bloqueado | o apelido responde | passou |
|  | nome próprio apontando para um domínio de perigo | o nome da empresa vence | passou |
|  | domínio do Active Directory que caiu numa lista | segue resolvendo | passou |
|  | domínio interno desligado | volta a valer o bloqueio | passou |
|  | resposta em modo zero | bloqueado do mesmo jeito | passou |
|  | horário comercial, um minuto antes de abrir | filtro ainda desligado | passou |
|  | horário comercial, no minuto de abrir | filtro ligado | passou |
|  | horário comercial, no último minuto | filtro ainda ligado | passou |
|  | horário comercial, um minuto depois | filtro desligado | passou |
|  | só dias úteis, no sábado | filtro desligado | passou |
| P29 | noite de sexta até sábado de manhã, sexta 23h | filtro ligado | passou |
|  | noite de sexta até sábado de manhã, sábado 5h | filtro ligado | passou |
|  | noite de sexta até sábado de manhã, sexta 5h | desligado, a noite de quinta não foi pedida | passou |
|  | noite de sexta até sábado de manhã, sábado 23h | filtro desligado | passou |
| P29 | noite de domingo que entra na segunda | a virada da semana funciona | passou |
|  | dia inteiro (00:00 às 23:59), último segundo | filtro ligado | passou |
|  | início igual ao fim | vale só naquele minuto | passou |
|  | DNS pela porta comum com servidor escrito para TLS | usa a porta 53 | passou |
|  | servidor externo em porta própria | porta mantida | passou |
|  | servidor externo IPv6 com TLS | endereço e nome corretos | passou |
|  | TLS sem porta escrita | usa 853 | passou |
|  | modo recursivo | nenhum servidor de terceiros | passou |
|  | modo recursivo com domínio interno | só o domínio interno é encaminhado | passou |
|  | domínio interno com dois servidores | os dois são usados | passou |
| P18 | domínio interno sem assinatura DNSSEC | aceito | passou |
| P18 | domínio interno terminado em .test | o DNS não responde por conta própria | passou |
| P18 | consulta reversa de 172.20 | encaminhada | passou |
|  | domínio interno desligado | não aparece no DNS | passou |
|  | DNSSEC desligado | sem validação | passou |
|  | registro de consultas desligado | nada é gravado | passou |
|  | DNS cifrado por TLS para os aparelhos | só a porta 853 abre | passou |
|  | DNS cifrado por HTTPS para os aparelhos | só a porta 8053 abre | passou |
|  | nome próprio com IPv4 e IPv6 | responde os dois | passou |
|  | dois servidores no mesmo nome | responde os dois endereços | passou |
|  | nome próprio comum | só ele, subdomínio não | passou |
|  | apelido de um apelido de um nome próprio | responde o endereço final | passou |
|  | apelido com curinga para nome próprio | subdomínios respondem também | passou |
|  | nome próprio desligado | não é escrito | passou |
|  | texto SPF com aspas simples | escrito sem quebrar o arquivo | passou |
|  | proteção contra endereço interno vindo de fora | faixas privadas recusadas | passou |
|  | proteção desligada | sem recusa | passou |
|  | apelido próprio para sistema com endereço interno | aceito na proteção | passou |
|  | nome da empresa proposital no texto livre | nome do grupo não vai para o arquivo | passou |
|  | servidor externo com texto no lugar do endereço | recusado | passou |
|  | servidor externo com porta 99999 | recusado | passou |
|  | servidor externo com quebra de linha | recusado | passou |
|  | nome próprio com curinga escrito no nome | recusado, há opção própria | passou |
|  | registro A com endereço IPv6 | recusado | passou |
|  | registro AAAA com endereço IPv4 | recusado | passou |
|  | registro SRV sem porta | recusado | passou |
|  | registro A com porta | recusado | passou |
|  | texto TXT com aspas duplas | recusado | passou |
|  | texto TXT com barra invertida | recusado | passou |
|  | texto TXT com mais de 255 letras | recusado | passou |
|  | grupo com nome de computador no lugar do IP | recusado | passou |
|  | grupo com máscara impossível | recusado | passou |
|  | site bloqueado com http:// na frente | recusado com aviso | passou |
|  | site bloqueado com espaço no meio | recusado | passou |
|  | domínio interno sem servidor | recusado | passou |
|  | lista com endereço que não é da web | recusada | passou |
|  | sem o grupo Todos | recusado | passou |
|  | dois grupos com o mesmo identificador | recusado | passou |
|  | grupo usando lista que não existe | recusado | passou |
|  | horário 24:00 | recusado | passou |
|  | horário sem nenhum dia | recusado | passou |
|  | atualização de listas a cada zero hora | recusada | passou |
|  | mesmo computador em dois grupos | recusado, não dá para saber qual vale | passou |
| P21 | apelido apontando para ele mesmo | aceito, é a exceção de um curinga | passou |
|  | dois apelidos em círculo | recusado | passou |
|  | nome com endereço e apelido ao mesmo tempo | recusado | passou |
|  | mesmo computador em dois grupos, um deles desligado | aceito | passou |
|  | computador num grupo e a rede dele em outro | aceito | passou |
|  | dois apelidos para o mesmo destino | aceito | passou |
|  | serviço bloqueado que saiu do catálogo numa versão nova | a configuração continua abrindo | passou |
|  | site bloqueado no registro | motivo é a lista | passou |
|  | resposta guardada na memória | aparece como rápida, do cache | passou |
|  | site bloqueado repetido | bloqueado, não cache | passou |
|  | servidor externo fora do ar | erro com o motivo | passou |
|  | consulta recusada | erro com o motivo | passou |
|  | site que não existe | não é bloqueio nem erro | passou |
|  | consulta por IPv6 | cliente registrado inteiro | passou |
|  | consulta do tipo HTTPS | tipo registrado | passou |
|  | consulta do tipo desconhecido | registrada | passou |
|  | consulta feita pelo próprio firewall | não é filtrada | passou |
|  | nome em letras misturadas (proteção 0x20) | gravado em minúsculas | passou |
|  | resposta em zero segundo | tempo zero, sem erro | passou |
|  | resposta de cinco segundos | tempo em milésimos | passou |
|  | pergunta interna de conferência | não entra no registro | passou |
|  | mensagem comum do serviço | não entra no registro | passou |
|  | linha cortada no meio | ignorada | passou |
|  | linha vazia | ignorada | passou |
|  | nome com texto de invasão | gravado como texto, sem executar | passou |
|  | resposta vazia de um site externo com endereço interno | marcada como proteção | passou |
|  | resposta vazia de site liberado à mão | não é marcada | passou |
|  | vinte grupos com listas, exceções e serviços misturados |  | passou |

## DHCP

| Nº | Situação | Esperado | Resultado |
| --- | --- | --- | --- |
|  | rede sem DHCP ligado | nenhuma placa atendida | passou |
|  | DHCP desligado em uma rede | só a outra é atendida | passou |
|  | placa desligada com DHCP configurado | não é atendida | passou |
| P38 | duas redes com DHCP | cada uma recebe o próprio roteador | passou |
|  | roteador escrito à mão | vale o escrito | passou |
|  | DNS escrito à mão | vale o escrito, na ordem | passou |
|  | dois firewalls com IP virtual | aparelhos usam o IP virtual | passou |
|  | IP virtual de outra rede na mesma placa | escolhe o da rede certa | passou |
|  | IP virtual só na outra placa | não é usado aqui | passou |
|  | tempo de empréstimo de dois minutos (evento) | aceito | passou |
|  | rede grande /16 | máscara correta | passou |
|  | rede pequena /28 | aceita | passou |
|  | faixa de um endereço só | aceita | passou |
|  | domínio próprio da empresa | enviado aos aparelhos | passou |
|  | reserva sem nome | aceita | passou |
|  | reserva desligada | não é escrita | passou |
| P33 | reserva dentro da própria faixa | aceita | passou |
|  | mesmo notebook com reserva no cabo e no Wi-Fi | aceito, um endereço em cada rede | passou |
|  | telefone IP com servidor de configuração (66) | enviado como texto | passou |
|  | controladora de Wi-Fi (43) em texto | enviado entre aspas | passou |
|  | número de um byte (23) | tamanho respeitado | passou |
|  | número de quatro bytes (2) | tamanho respeitado | passou |
|  | opção só para uma rede | não vai para a outra | passou |
|  | boot pela rede com o mesmo arquivo nos dois modos | uma linha só | passou |
|  | faixa ao contrário (200 a 100) | recusada | passou |
| P35 | faixa que passa para a rede vizinha | recusada | passou |
|  | duas reservas para o mesmo endereço | recusadas | passou |
|  | mesmo aparelho com dois endereços na mesma rede | recusado | passou |
| P35 | mesmo MAC em maiúsculas e minúsculas | reconhecido como repetido | passou |
|  | reserva de outra rede | recusada | passou |
| P35 | reserva com o endereço do firewall | recusada, derrubaria a rede | passou |
|  | reserva com o IP virtual | recusada, derrubaria a rede | passou |
|  | reserva desligada com o endereço do firewall | aceita | passou |
|  | reserva com endereço livre | aceita | passou |
|  | empréstimo de um minuto | recusado | passou |
|  | empréstimo de mais de 30 dias | recusado | passou |
|  | faixa em IPv6 | recusada | passou |
|  | MAC com letras inválidas | recusado | passou |
|  | nome de reserva com espaço | recusado | passou |
| P35 | nome de reserva com quebra de linha | recusado | passou |
|  | opção que o ARGOS já envia (roteador, 3) | recusada | passou |
|  | mesma opção duas vezes | recusada | passou |
| P35 | texto de opção com aspas | recusado | passou |
|  | número grande demais para um byte | recusado | passou |
|  | boot pela rede sem arquivo | recusado | passou |
|  | arquivo de boot com vírgula | recusado | passou |
|  | domínio com espaço | recusado | passou |
|  | nenhum aparelho ainda | mostra só as reservas | passou |
|  | aparelho reservado conectado no cabo | aparece uma vez no cabo, e a reserva do Wi-Fi continua | passou |
| P33 | aparelho ainda com o endereço antigo | mostra o endereço em uso, não o reservado | passou |
|  | empréstimo vencido | não aparece | passou |
|  | empréstimo sem prazo | aparece | passou |
|  | linha cortada por queda de luz | as outras continuam aparecendo | passou |
|  | endereço estragado no arquivo | a tela não quebra | passou |
|  | empréstimos IPv6 no arquivo | ignorados | passou |
|  | lixo no arquivo | ignorado | passou |
|  | lista de aparelhos em ordem de endereço (9 antes de 10) e nome desconhecido em branco |  | passou |
|  | firewall reserva | não entrega endereços | passou |
|  | reserva assume | começa a entregar | passou |
|  | principal volta a ser reserva | para de entregar | passou |
|  | firewall único | entrega | passou |
|  | serviço caiu sozinho | é levantado de novo | passou |
|  | nenhuma rede com DHCP e o serviço rodando | é parado | passou |
|  | serviço de DHCP que não inicia é avisado e tentado de novo |  | passou |

## Atualização

| Nº | Situação | Esperado | Resultado |
| --- | --- | --- | --- |
| P62 | GitHub recusa por limite de acessos | o painel explica e espera a hora de liberar | passou |
| P62 | GitHub recusa com código 429 e prazo | respeita o prazo pedido | passou |
| P62 | GitHub recusa sem dizer até quando | tenta de novo em uma hora | passou |
| P62 | prazo absurdo de um ano | tenta de novo em no máximo seis horas | passou |
| P62 | relógio do firewall adiantado, prazo no passado | espera ao menos dez minutos | passou |
|  | GitHub nega por outro motivo (403 comum) | mostra o código, sem culpar o limite | passou |
|  | GitHub fora do ar (503) | mostra o código e tenta em dez minutos | passou |
|  | resposta é uma página de aviso do provedor | recusada como inesperada | passou |
|  | resposta cortada no meio | recusada | passou |
|  | resposta sem os arquivos | recusada | passou |
|  | versão de teste publicada (0.2.0-rc1) | ignorada | passou |
|  | nome de versão com comando dentro | ignorado | passou |
|  | publicação sem o arquivo de assinatura | ignorada até ficar completa | passou |
|  | notas da versão enormes | cortadas em 4000 letras | passou |
|  | publicação sem notas | aceita | passou |
|  | resposta com mais de um megabyte | recusada | passou |
|  | nenhuma versão publicada ainda (404) | sem erro no painel | passou |
|  | versão baixada uma vez | não é baixada de novo | passou |
|  | arquivo da versão estragado no disco | baixado de novo | passou |
| P62 | limite do GitHub durante o download | explicado, nada instalado | passou |
|  | download cortado no meio | assinatura não confere, nada fica no disco | passou |
|  | arquivo de versão antiga esquecido no disco | apagado | passou |
|  | arquivo publicado grande demais | recusado | passou |
| P57 | 100 MB livres no disco | não começa e diz quanto falta | passou |
| P57 | disco totalmente cheio | não começa, a versão atual segue no ar | passou |
| P57 | espaço suficiente | atualiza | passou |
| P60 | usuários, senhas e segundo fator depois de atualizar | idênticos | passou |
| P56 | versão nova não funciona neste equipamento | a anterior volta sozinha, com a configuração idêntica | passou |
| P59 | versão nova cai segundos depois de iniciar | não é aceita | passou |
| P59 | versão nova demora a subir e fica estável | é aceita | passou |
| P59 | versão nova liga e desliga sem parar | não é aceita | passou |
| P61 | país dos servidores do GitHub bloqueado | a atualização, as listas e a hora do próprio firewall não passam pela regra | passou |
| P61 | a resposta do GitHub entra antes de a regra de país ser lida |  | passou |
|  | atualização automática só em dias úteis, hoje é sábado | espera | passou |
|  | vários ciclos dentro da hora marcada | começa uma vez só | passou |
|  | fuso horário estragado na configuração | usa a hora da máquina, não trava | passou |
|  | pacote sendo instalado na hora de atualizar | espera e diz por quê | passou |
|  | clicar em atualizar já na versão mais nova | recusado com explicação | passou |
|  | versão nova vista em duas consultas | um aviso só | passou |
|  | plano de atualização cortado por queda de luz | recomeça do zero, não instala às cegas | passou |
|  | atualizar antes da configuração inicial | recusado | passou |

## Proteção contra invasões

| Nº | Situação | Esperado | Resultado |
| --- | --- | --- | --- |
|  | regra comum de vírus | aceita, gravidade 1, pode bloquear | passou |
|  | regra desligada pelo autor (#) | ignorada | passou |
|  | regra desligada com espaço (# alert) | ignorada | passou |
|  | regra de deixar passar (pass) | ignorada, não abre furo | passou |
|  | regra que já vem como drop | aceita, quem decide é o ARGOS | passou |
|  | regra que já vem como reject | aceita, quem decide é o ARGOS | passou |
|  | regra sem número | ignorada | passou |
|  | regra com número zero | ignorada | passou |
|  | regra com número maior que o Suricata aceita | ignorada | passou |
|  | regra com número escrito em letras | ignorada | passou |
|  | regra que roda programa (lua) | ignorada | passou |
|  | regra que grava arquivo (filestore) | ignorada | passou |
|  | regra que lê lista do disco (dataset) | ignorada | passou |
|  | regra que altera o conteúdo (replace) | ignorada | passou |
|  | palavra proibida em maiúsculas (LUA) | ignorada também | passou |
|  | palavra proibida só dentro do texto | aceita, é só texto | passou |
|  | regra de protocolo industrial desligado | ignorada | passou |
|  | regra de protocolo ligado (SMB) | aceita | passou |
|  | aspas sem fechar | ignorada | passou |
|  | parêntese sem fechar | ignorada | passou |
|  | texto depois do fim da regra | ignorada | passou |
|  | caractere invisível no meio | ignorada | passou |
|  | gravidade escrita na regra | vale a escrita | passou |
|  | tipo de ataque desconhecido | gravidade 3, a menor | passou |
|  | regra que só marca conexão (noalert) | nunca bloqueia | passou |
|  | uso de programa proibido por política (acesso remoto) | avisa e nunca bloqueia | passou |
| P45 | regra que é só pista (ET HUNTING) | avisa e nunca bloqueia | passou |
| P45 | regra informativa (ET INFO) sobre site HTTP | avisa e nunca bloqueia | passou |
|  | regra de várias linhas quebrada | pedaço ignorado | passou |
|  | linha vazia | ignorada | passou |
|  | modo de aviso | nenhuma regra bloqueia | passou |
|  | modo de bloqueio | só ataque grave bloqueia | passou |
|  | modo de bloqueio até gravidade 2 | bloqueia as duas mais graves | passou |
|  | modo de bloqueio até gravidade 3 | bloqueia todas as que podem | passou |
| P45 | alarme falso silenciado pelo painel | a regra sai do exame | passou |
|  | silenciar uma regra que não existe | nada muda | passou |
|  | a mesma regra em duas fontes entra uma vez, e a fonte ainda não baixada não atrapalha |  | passou |
| P44 | o exame olha só o que atravessa o firewall | acesso ao próprio firewall, IP virtual, par, gateways e DNS nunca são cortados | passou |
| P44 | um ataque corta o pacote, não o endereço | ninguém entra em lista de banidos | passou |
|  | rede interna com faixa pública | conta como rede de dentro | passou |
|  | faixas privadas | contam como rede de dentro | passou |
|  | IPv6 local | conta como rede de dentro | passou |
|  | nenhuma rede escolhida | examina os links de internet ligados | passou |
|  | rede interna escolhida | examina só ela | passou |
|  | link desligado escolhido junto | é deixado de fora | passou |
|  | silenciar regra que não é número | recusado | passou |
|  | gravidade 4 | recusada | passou |
|  | buscar regras a cada hora | recusado, a fonte bloqueia quem insiste | passou |
|  | rede que não existe | recusada | passou |
|  | endereço de regras sem ser da web | recusado | passou |
|  | ataque detectado | aviso com origem e destino | passou |
|  | ataque bloqueado | aviso diz bloqueado | passou |
|  | alerta leve | registrado como informação | passou |
|  | ping suspeito, sem porta | aviso sem porta | passou |
|  | ataque por IPv6 | endereços completos | passou |
|  | mesmo ataque vindo de dois lugares | dois avisos | passou |
|  | dois ataques diferentes da mesma origem | dois avisos | passou |
|  | mesmo ataque mil vezes | um aviso só, e a contagem certa | passou |
|  | nome do ataque com quebra de linha | vira uma linha só | passou |
|  | nome do ataque com três mil letras | cortado | passou |
|  | mensagem que não é alerta | ignorada | passou |
|  | alerta com endereço falso no lugar do IP | recusado | passou |
|  | alerta sem origem | recusado | passou |
|  | mensagem cortada | recusada | passou |
|  | mensagem que não é objeto | recusada | passou |
|  | servidor de regras responde 404 | aviso, cópia antiga continua | passou |
|  | pacote de regras cortado | aviso, cópia antiga continua | passou |
|  | pacote sem nenhuma regra | aviso, cópia antiga continua | passou |
|  | página de login no lugar das regras | aviso, cópia antiga continua | passou |
|  | pacote só com regras proibidas | aviso, cópia antiga continua | passou |
|  | registro das regras gravado como lista | recomeça e baixa | passou |
|  | registro das regras cortado | recomeça e baixa | passou |
|  | registro das regras com valor sem sentido | recomeça e baixa | passou |
|  | relógio esteve adiantado | a busca de regras não fica parada por meses | passou |

## Listas de ameaças e países

| Nº | Situação | Esperado | Resultado |
| --- | --- | --- | --- |
|  | faixa brasileira | entra no Brasil | passou |
|  | faixa com quantidade fora de potência de dois | tamanho exato | passou |
|  | faixa reservada, sem dono | fora de todos os países | passou |
|  | faixa disponível | fora de todos os países | passou |
|  | rede privada registrada por engano | nunca entra, a rede interna não é cortada | passou |
|  | faixa que começa pública e invade uma privada | nunca entra | passou |
|  | código de país em minúsculas | ignorado | passou |
|  | código de país com texto estranho | ignorado | passou |
|  | número de sistema autônomo | ignorado | passou |
|  | arquivo de países cortado | recusado, a cópia antiga fica | passou |
|  | arquivo de países sem cabeçalho | recusado | passou |
|  | arquivo de países com endereço inválido | recusado | passou |
|  | arquivo de países vazio | recusado | passou |
|  | lista com um endereço por linha | entra | passou |
|  | lista com rede | entra a rede inteira | passou |
|  | lista com rede escrita pelo meio (…5/24) | entra a rede inteira | passou |
|  | lista com intervalo | entra do primeiro ao último | passou |
|  | lista em CSV com data depois | entra só o endereço | passou |
|  | lista com comentário depois de ponto e vírgula | entra só o endereço | passou |
|  | lista com fim de linha do Windows | entra | passou |
|  | lista que inclui a rede 192.168 | ignorada, a rede interna não é cortada | passou |
|  | lista que inclui a rede 10 | ignorada | passou |
|  | lista que inclui a faixa de CGNAT | ignorada | passou |
|  | lista com 0.0.0.0/0 | ignorada, não corta a internet | passou |
|  | lista com metade da internet (128.0.0.0/1) | ignorada | passou |
|  | lista com ::/0 | ignorada | passou |
|  | lista com endereço de grupo (multicast) | ignorada | passou |
|  | intervalo ao contrário | ignorado | passou |
|  | intervalo que mistura IPv4 e IPv6 | ignorado | passou |
|  | nome no lugar do endereço | ignorado | passou |
|  | comando no lugar do endereço | ignorado | passou |
|  | duas faixas vizinhas | viram uma só | passou |
|  | faixa dentro de outra | vira uma só | passou |
|  | mesmo endereço duas vezes | entra uma vez | passou |
|  | grupo com IPv4 e IPv6 | cada um no seu conjunto | passou |
|  | nome que responde 0.0.0.0 | endereço descartado | passou |
|  | nome que responde 127.0.0.1 | endereço descartado | passou |
|  | nome que responde endereço do escritório | aceito | passou |
|  | nome que responde 169.254 | endereço descartado | passou |
|  | nome que responde texto | descartado | passou |
|  | nome que responde IPv6 local (fe80) | descartado | passou |
|  | país com três letras | recusado | passou |
|  | lista com endereço local do firewall (file) | recusada | passou |
|  | dois grupos com o mesmo nome | recusados | passou |
|  | registro de listas gravado como lista | recomeça e baixa | passou |
|  | registro de listas com valor sem sentido | recomeça e baixa | passou |
|  | registro de listas cortado | recomeça e baixa | passou |
|  | registro de versão antiga, sem campos | completa e baixa | passou |
|  | relógio esteve adiantado | a lista de endereços volta a atualizar | passou |
|  | a mesma lista em dois grupos é baixada uma vez, no intervalo menor |  | passou |

## Portal de visitantes

| Nº | Situação | Esperado | Resultado |
| --- | --- | --- | --- |
|  | código digitado como está no papel | entra | passou |
|  | código em minúsculas | entra | passou |
|  | código sem o traço | entra | passou |
|  | código com espaços no meio e no fim | entra | passou |
|  | código com um traço a mais | entra | passou |
|  | código com uma letra trocada | recusado | passou |
|  | código com uma letra a mais | recusado | passou |
|  | código pela metade | recusado | passou |
|  | campo vazio | recusado | passou |
|  | código com texto de invasão | recusado | passou |
|  | código com dez mil letras | recusado sem travar | passou |
|  | mesmo código em dois celulares | vale só no primeiro | passou |
|  | visitante sai e volta em meia hora | continua conectado, com o tempo que resta | passou |
|  | tempo do código acabou | desconecta e o código não serve mais | passou |
|  | código entregue hoje e usado amanhã | o tempo conta só do primeiro uso | passou |
|  | código guardado além do prazo | recusado | passou |
|  | código apagado com o visitante conectado | desconecta na hora | passou |
|  | visitante desconectado pela recepção | não volta com o mesmo código | passou |
|  | regra do portal alterada com visitantes conectados | ninguém cai | passou |
|  | um visitante desconectado | os outros continuam | passou |
|  | relógio do firewall volta um dia | visitante continua conectado | passou |
|  | 200 códigos impressos de uma vez | todos diferentes e sem letras que se confundem | passou |
|  | pedir zero códigos | recusado | passou |
|  | pedir mil códigos de uma vez | recusado | passou |
|  | código de um minuto | recusado | passou |
|  | código válido por dois anos | recusado | passou |
|  | quantidade em letras | recusada | passou |
|  | apagar código que não existe | avisado | passou |
|  | desconectar visitante que não existe | avisado | passou |
|  | arquivo de visitantes com MAC inválido | ignorado, não chega ao firewall | passou |
|  | arquivo de visitantes com fim infinito | ignorado | passou |
|  | arquivo de visitantes com lista no lugar de objeto | ignorado | passou |
|  | arquivo de visitantes com verdadeiro no lugar da hora | ignorado | passou |
|  | arquivo de códigos com código de outro formato | ignorado | passou |
|  | sessão de um minuto | recusada | passou |
|  | sessão de mais de 30 dias | recusada | passou |
|  | aparelho liberado com MAC inválido | recusado | passou |
|  | portal em rede que não existe | recusado | passou |
|  | portal no link de internet | recusado | passou |
|  | título com mais de 80 letras | recusado | passou |
|  | celular abre a página | atendido | passou |
|  | teste de internet do celular (HEAD) | atendido | passou |
|  | envio do código | atendido com o conteúdo | passou |
|  | navegador sem o campo Host | atendido | passou |
|  | pedido de apagar (DELETE) | recusado | passou |
|  | envio sem tamanho | recusado | passou |
|  | envio com dois tamanhos | recusado | passou |
|  | envio com tamanho negativo | recusado | passou |
|  | envio de um megabyte | recusado | passou |
|  | cabeçalho sem fim | recusado | passou |
|  | texto que não é HTTP | recusado | passou |
|  | tentativa de HTTP/2 | recusada | passou |
|  | página com título e termos com &lt;script> | texto mostrado, nunca executado | passou |
|  | visitante conectado | mostra o tempo que falta | passou |
|  | aparelho liberado | diz que não precisa de cadastro | passou |
|  | rede de visitantes fora do ar | sem formulário para preencher à toa | passou |
|  | falta 1 minuto | singular | passou |
|  | faltam 60 minutos | vira hora | passou |
|  | faltam 61 minutos | continua em minutos | passou |
|  | falta um dia | vira dia | passou |
|  | faltam trinta dias | vira dias | passou |

## Controle por IP e MAC

| Nº | Situação | Esperado | Resultado |
| --- | --- | --- | --- |
|  | aparelho cadastrado sem limite | livre | passou |
|  | aparelho bloqueado | cortado | passou |
|  | bloqueado e também fora do horário | o motivo mostrado é o bloqueio | passou |
|  | fora do horário permitido | só a internet é cortada | passou |
|  | horário do grupo | vale para o aparelho do grupo | passou |
|  | aparelho com limite próprio num grupo com horário | vale o limite próprio | passou |
|  | aparelho de outra rede | o horário do grupo não o atinge | passou |
|  | notebook com reserva no DHCP, ainda desligado | já conta no grupo da reserva | passou |
|  | aparelho com horário livre o dia todo | livre | passou |
|  | cadastro desligado | o aparelho volta a ser desconhecido e não fica preso no bloqueio | passou |
|  | notebook com cabo e Wi-Fi | bloqueio corta os dois MACs | passou |
|  | funcionário na VPN, sem MAC | bloqueado pelo endereço, IPv4 e IPv6 | passou |
|  | aparelho bloqueado troca de IP para tentar escapar | o bloqueio é pelo MAC | passou |
| P29 | expediente com almoço, às 11h | internet aberta | passou |
| P29 | expediente com almoço, às 12h30 | internet fechada | passou |
| P29 | expediente com almoço, às 14h | internet aberta | passou |
| P29 | expediente com almoço, no domingo | internet fechada | passou |
| P29 | turno da noite junto com o da manhã, às 2h | internet aberta | passou |
|  | dois períodos que se sobrepõem | vale a soma dos dois | passou |
|  | cota do dia | recomeça à meia-noite do escritório, não de Londres | passou |
|  | cota da semana | recomeça na segunda-feira | passou |
|  | cota do mês | recomeça no dia 1 | passou |
|  | cota da semana na virada do ano | conta de segunda a domingo | passou |
|  | 79% da cota usada | nada acontece | passou |
|  | 80% da cota usada | um aviso | passou |
|  | cota estourada com bloqueio | corta a internet e avisa | passou |
|  | cota estourada só com aviso | avisa e não corta | passou |
|  | cota de quem usa cabo e Wi-Fi | os dois somam | passou |
|  | cota aumentada no painel | a internet volta na hora | passou |
|  | contagem gravada como lista | recomeça sem travar | passou |
|  | contagem gravada pela metade | recomeça sem travar | passou |
|  | contagem com texto no lugar do número | recomeça sem travar | passou |
|  | pausa de 10 minutos | vale | passou |
|  | pausa que já terminou | não vale | passou |
|  | pausa de dez anos no arquivo | não vale, é erro | passou |
|  | pausa com texto no lugar da hora | não vale | passou |
|  | pausa de aparelho que foi apagado | ignorada | passou |
|  | arquivo de pausas gravado como lista | ignorado | passou |
|  | alguém troca de MAC sem parar | a memória do firewall não acaba, e o cadastrado segue contado | passou |
| P39 | repetidor de Wi-Fi com vários aparelhos atrás | aviso de roteador na rede | passou |
| P39 | roteador cadastrado como equipamento de rede | sem aviso | passou |
|  | servidor com vários endereços | sem aviso | passou |
|  | dois aparelhos com o mesmo MAC | aviso de conflito | passou |
| P39 | aparelhos atrás de um repetidor, com o mesmo MAC | cada IP cadastrado tem o próprio nome | passou |
|  | MAC de grupo (multicast) | recusado, não é de um aparelho | passou |
|  | MAC de difusão (ff:ff) | recusado | passou |
|  | aparelho sem MAC nem endereço | recusado | passou |
|  | mesmo MAC em dois aparelhos | recusado | passou |
|  | aparelho de pessoa não cadastrada | recusado | passou |
|  | cota de zero | recusada | passou |
|  | limite para grupo que não existe | recusado | passou |
|  | dois limites para o mesmo grupo | recusados | passou |
|  | aprovação exigida em rede que não existe | recusada | passou |
|  | aprovação exigida no link de internet | recusada | passou |
|  | pausar o próprio computador em uso | recusado, cortaria o painel | passou |
|  | pausar pelo firewall reserva | recusado, com aviso de onde fazer | passou |
|  | usuário de consulta tenta pausar | recusado | passou |
|  | pausar por quarenta dias | recusado | passou |
|  | retomar duas vezes | sem erro | passou |
|  | pedir consumo por ano | recusado com explicação | passou |
|  | pedir consumo com data inválida | recusado | passou |
|  | consumo de aparelho não cadastrado, pelo MAC | responde vazio, sem erro | passou |
|  | consumo de aparelho que não existe | avisado | passou |
|  | cota somada nos dois firewalls | valores estranhos do outro lado não estragam a conta | passou |

## Cópia e restauração

| Nº | Situação | Esperado | Resultado |
| --- | --- | --- | --- |
| P51 | arquivo vazio | recusado com motivo | passou |
| P51 | arquivo cortado no download | recusado com motivo | passou |
| P51 | uma foto no lugar do backup | recusada com motivo | passou |
| P51 | senha errada | recusada com motivo | passou |
| P51 | senha com espaço a mais | recusada com motivo | passou |
| P51 | um bit trocado no arquivo | recusado, a alteração é percebida | passou |
| P51 | configuração sem cifra escrita à mão | recusada | passou |
| P51 | arquivo do pfSense no lugar errado | diz onde enviar | passou |
| P50 | cópia de um ARGOS mais novo | recusada, pede para atualizar antes | passou |
| P50 | cópia só com uma parte sem sentido | recusada | passou |
| P50 | cópia com campo que não existe | recusada, nada é ignorado em silêncio | passou |
| P50 | cópia que é uma lista | recusada | passou |
| P53 | restaurar por cima de outra configuração deixa tudo idêntico à cópia, e o que não estava nela sai |  | passou |
| P55 | acento, &, &lt;, aspas, barra e emoji sobrevivem a salvar, baixar a cópia, restaurar e ler de novo |  | passou |
| P49 | restaurou e não confirmou | tudo volta ao que era | passou |
| P49 | faltou luz antes de confirmar | volta ao que era ao ligar | passou |
| P49 | restaurar de novo com uma restauração em teste | recusado até confirmar ou voltar | passou |
|  | usuário de consulta tenta baixar ou restaurar | recusado | passou |
|  | restaurar pelo firewall reserva | recusado | passou |
|  | cópia com outros usuários | entram os da cópia, e quem não está nela sai na hora | passou |
|  | arquivo de cópia aberto num editor | não mostra senha, usuário nem rede | passou |
|  | senha do arquivo digitada errada | não aparece nos registros | passou |
|  | cópia que o nftables recusa | recusada antes de mudar algo | passou |
| P48 | outro computador, sem informar as placas | pergunta todas e nada muda | passou |
| P48 | só uma das placas informada | pergunta a que falta | passou |
| P48 | placa informada que não existe aqui | pergunta de novo | passou |
| P48 | todas as placas informadas | redes nas placas certas | passou |
| P48 | VLAN sobre a placa trocada | a VLAN acompanha a placa | passou |
| P48 | grupo de placas (bond) | pergunta cada placa do grupo, não o grupo | passou |
| P48 | grupo de placas informado | o grupo usa as placas novas | passou |
| P48 | placa que não será usada | a rede dela fica desligada, o resto volta | passou |
| P48 | rede desligada na cópia, com placa que não existe | não pergunta à toa | passou |
| P48 | duas redes na mesma placa nova | recusado | passou |
|  | a mesma máquina com uma placa USB desconectada | restaura sem perguntar | passou |
| P52 | cópia diária | é aberta e conferida depois de gravada | passou |
| P52 | cópia diária gravada pela metade | descartada com aviso, e a cópia antiga não é apagada | passou |
| P52 | disco cheio na hora da cópia | aviso, sem parar o firewall | passou |
| P52 | firewall reiniciado várias vezes no dia | uma cópia por dia | passou |
| P52 | alteração ainda em teste na hora da cópia | espera a confirmação | passou |

## Importação do pfSense

| Nº | Situação | Esperado | Resultado |
| --- | --- | --- | --- |
| P54 | link com MTU de 1200 | o link vem, com o MTU padrão e aviso | passou |
| P54 | sub-rede IPv6 acima do limite | a LAN vem, com aviso | passou |
| P54 | link com limite de perda de 3% | o link vem, com o limite padrão | passou |
| P54 | link com atraso de 20 segundos | o link vem, com o limite padrão | passou |
| P54 | link com três valores fora do limite | o link vem, os três são citados | passou |
| P54 | DHCP com empréstimo de 60 dias | a faixa vem, com o tempo padrão | passou |
|  | DHCP com empréstimo de um minuto | a faixa vem | passou |
|  | link sem endereço de teste | ganha um e avisa | passou |
|  | link com teste desligado | volta a ser testado, com aviso | passou |
|  | link desligado no pfSense | vem desligado | passou |
|  | mesmo MAC em duas reservas | vale a primeira, a outra é citada | passou |
|  | mesmo IP em duas reservas | vale a primeira, a outra é citada | passou |
|  | reserva com o IP do próprio firewall | fica de fora, sem conflito de IP | passou |
|  | reserva sem MAC | fica de fora, as outras vêm | passou |
|  | reserva de outra rede | fica de fora | passou |
|  | reserva dentro da faixa distribuída | vem | passou |
|  | reserva com nome de máquina com acento e espaço | o nome é ajustado | passou |
|  | DHCP desligado no pfSense | não vem ligado | passou |
|  | DHCP com servidor de hora e lista de MACs | as opções sem equivalente são citadas | passou |
|  | DHCP com quatro servidores de DNS | vêm todos | passou |
|  | computador em dois grupos do SquidGuard | fica só no primeiro, como era | passou |
|  | grupo cujos computadores já estão todos em outro | não vem repetido | passou |
|  | computador num grupo ligado e noutro desligado | os dois vêm como eram | passou |
|  | grupo do filtro com horário | vem valendo o tempo todo, com aviso | passou |
|  | grupo do filtro por usuário | fica de fora e é citado | passou |
|  | filtro com lista pronta que não está no arquivo | citada para escolher outra | passou |
|  | filtro só com o que é permitido (whitelist) | continua fechado | passou |
|  | Squid instalado e desligado | o filtro não liga sozinho | passou |
|  | horário que termina 24:00 | vira 23:59 e a regra vem | passou |
| P29 | horário com dois períodos no dia () | vira duas regras | passou |
|  | horário por data do ano | a regra fica de fora, nunca vira permanente | passou |
|  | grupos de IP que apontam um para o outro | a volta é cortada, com aviso | passou |
|  | grupo de IP vazio usado numa regra de bloqueio | a regra não vira bloqueio de tudo | passou |
|  | dois grupos cujos nomes só mudam no acento | vêm os dois, sem se misturar | passou |
|  | regra que usa um link apagado | fica de fora, não sai por outro link | passou |
|  | regra que usa um grupo de IP apagado | fica de fora | passou |
|  | bloqueio que não pôde vir | o relatório diz que era um bloqueio | passou |
|  | regra só de IPv6 numa rede sem IPv6 | não faz falta, e diz isso | passou |
|  | regra com limite de conexões por computador | o limite vem | passou |
|  | regra desligada | vem desligada | passou |
|  | duas regras com a mesma descrição | vêm as duas, na ordem | passou |
|  | regra sem descrição | vem | passou |
|  | regra de controle de banda (match) | fica de fora e é citada | passou |
|  | redirecionamento para o próprio firewall | fica de fora | passou |
|  | redirecionamento de uma faixa de portas | a faixa vem | passou |
|  | dois redirecionamentos da mesma porta | a importação não esconde: vêm os dois ou um é citado | passou |
|  | nome interno repetido | aceito | passou |
| P23 | nome interno com sublinhado | vem | passou |
| P54 | nome interno inválido entre válidos | só ele fica de fora | passou |
|  | nome interno com IPv4 e IPv6 | vira dois registros | passou |
| P01 | domínio interno com dois servidores | os dois vêm | passou |
|  | domínio interno em outra porta | fica de fora e é citado | passou |
|  | fuso horário inventado | fica o do ARGOS, com aviso | passou |
|  | rota para rede que passa pelo escritório vizinho | sem próximo salto, é citada | passou |
|  | túneis IPsec e WireGuard | citados para refazer | passou |
| P55 | acento, &, &lt;, aspas e emoji na descrição da regra | iguais | passou |
| P55 | os mesmos caracteres no nome da interface | iguais | passou |
| P55 | os mesmos caracteres na reserva de DHCP | iguais | passou |
| P55 | descrição entre CDATA, como o pfSense grava | igual | passou |
|  | VPN que estava ligada no pfSense | chega desligada | passou |
|  | VPN com login e senha | chega desligada, com a senha guardada e fora do relatório | passou |
|  | DDNS do No-IP ligado no pfSense | chega desligado, a VM ou o ARGOS em teste não toma o nome do cliente | passou |
|  | DDNS do Cloudflare | chega desligado e avisa do token | passou |
|  | DDNS do DuckDNS | chega desligado | passou |
| P54 | o relatório diz quantos itens de cada parte vieram iguais, e um por um os que mudaram ou ficaram de fora |  | passou |
|  | importar o mesmo arquivo duas vezes dá a mesma configuração, sem duplicar nada |  | passou |

## Registros, métricas e entrada no painel

| Nº | Situação | Esperado | Resultado |
| --- | --- | --- | --- |
| P43 | pico de consultas maior que a fila | os totais batem com os registros | passou |
| P43 | energia cai com registros já gravados | totais e registros iguais ao voltar | passou |
| P41 | um computador faz três mil consultas | é o primeiro da lista no painel | passou |
|  | nome de site gigante, com acento ou com comando de banco | gravado como texto | passou |
|  | busca com % no registro | procura o sinal, não vale como curinga | passou |
|  | busca por período | só o que aconteceu nele | passou |
|  | relógio volta duas horas | o registro novo continua em primeiro | passou |
|  | filtro por computador e por bloqueado juntos | só o que atende aos dois | passou |
|  | uma tela aberta com defeito | o registro é gravado assim mesmo | passou |
|  | evento com gravidade inventada | recusado | passou |
|  | pedido de um bilhão de linhas | limitado a mil | passou |
|  | firewall recém-instalado, sem dados | zeros, sem erro | passou |
|  | evento com dado que não vira texto simples | gravado assim mesmo | passou |
|  | banco de registros virou texto | guardado à parte, e um novo começa | passou |
|  | banco de registros com o começo apagado | guardado à parte, e um novo começa | passou |
|  | banco de registros vazio (0 byte) | começa do zero | passou |
|  | registro do firewall cortado | ignorado | passou |
|  | registro de outro programa | ignorado | passou |
|  | registro com porta que não é número | não derruba a leitura | passou |
|  | registro com protocolo desconhecido | não derruba a leitura | passou |
| P46 | senha errada com nome.sobrenome | trava após cinco erros | passou |
| P46 | senha errada com usuário vazio | trava após cinco erros | passou |
| P46 | senha errada com usuário enorme | trava após cinco erros | passou |
| P46 | senha errada com quebra de linha no usuário | trava após cinco erros | passou |
| P46 | senha errada com acento e emoji | trava após cinco erros | passou |
| P46 | senha errada com o usuário certo | trava após cinco erros | passou |
| P46 | usuário com texto de invasão | trava após cinco erros | passou |
| P46 | um nome diferente a cada tentativa | a trava vale para o computador, não para o nome | passou |
|  | quatro erros e depois a senha certa | entra, e a contagem recomeça | passou |
|  | trava ativa | a mensagem diz quanto esperar | passou |
|  | usuário que existe e que não existe | mesma resposta, não revela quem existe | passou |
|  | senha de cinco mil letras | recusada sem travar o painel | passou |
|  | sair do painel | a sessão morre na hora | passou |
|  | usuário de consulta tenta aplicar | recusado | passou |
|  | sessão inventada | recusada | passou |
|  | outro site tenta usar a sessão aberta | recusado | passou |
| P46 | atacante de um endereço trava só a si mesmo; o administrador entra de outro |  | passou |
| P46 | atacante troca o final do IPv6 a cada tentativa | a trava vale para a rede inteira dele | passou |

## Avisos, Nagios, DDNS, nobreak e pacotes

| Nº | Situação | Esperado | Resultado |
| --- | --- | --- | --- |
|  | evento com quebra de linha no texto | o aviso sai, e o assunto do e-mail não aceita cabeçalho injetado | passou |
|  | servidor de e-mail fora do ar | o Telegram continua avisando, e o e-mail recebe tudo ao voltar | passou |
|  | sem internet por horas, com centenas de eventos | a fila tem limite, e o mais novo chega | passou |
|  | canal com defeito por muito tempo | uma linha no registro, não centenas | passou |
|  | canal com defeito desligado no painel | a fila dele some, e o alerta também | passou |
|  | cinquenta eventos juntos | uma mensagem só com todos | passou |
|  | evento crítico junto de aviso leve | o crítico vai no assunto | passou |
|  | só eventos críticos escolhidos | erro comum não gera aviso | passou |
|  | evento com cinco mil letras | assunto curto | passou |
|  | nenhum canal preenchido | nada fica na fila | passou |
|  | fuso horário que o sistema não conhece | o aviso sai em horário universal | passou |
|  | e-mail recusa o destinatário | motivo sem expor a senha | passou |
|  | servidor de e-mail desliga no meio | motivo claro | passou |
|  | servidor de e-mail não responde | motivo claro | passou |
|  | senha de e-mail com acento | motivo claro | passou |
|  | token do Telegram errado | motivo claro | passou |
|  | conversa do Telegram que não existe | motivo claro | passou |
|  | robô expulso do grupo | motivo claro | passou |
|  | Telegram pede para esperar (429) | tenta de novo depois | passou |
|  | resumo do dia num dia com milhares de erros | diz "1000 ou mais", não um número errado | passou |
|  | DDNS: provedor em manutenção (página HTML) | tenta de novo | passou |
|  | DDNS: resposta vazia | tenta de novo | passou |
|  | DDNS: nome que não é da conta | para e avisa, insistir bloqueia a conta | passou |
|  | DDNS: conta bloqueada por excesso | para e avisa | passou |
|  | DDNS: resposta em maiúsculas | entendida | passou |
|  | DDNS: provedor pede cadastro pago | para e avisa | passou |
|  | DDNS desligado, como chega do pfSense | nenhum pedido sai, o nome do cliente não muda | passou |
|  | dois nomes, um recusado | o outro é atualizado | passou |
|  | todos os links fora do ar | nenhum pedido, e atualiza ao voltar | passou |
|  | Nagios: placa que não existe | desconhecido, não verde | passou |
|  | Nagios: verificação sem dizer a placa | desconhecido | passou |
|  | Nagios: verificação com nome de comando de sistema | desconhecido, nada é executado | passou |
|  | Nagios: placa sem link de internet | desconhecido, sem dados | passou |
|  | Nagios: placa ligada sem endereço | crítico | passou |
|  | Nagios: placa com IPv4 e IPv6 | os dois na resposta | passou |
|  | Nagios: firewall principal | verde | passou |
|  | Nagios: firewall reserva | verde, é o esperado | passou |
|  | Nagios: par com configuração diferente | atenção | passou |
|  | Nagios: versão nova disponível | atenção | passou |
|  | Nagios: arquivo de estado vazio | nunca responde verde | passou |
|  | Nagios: arquivo de estado cortado | nunca responde verde | passou |
|  | Nagios: arquivo de estado é uma lista | nunca responde verde | passou |
|  | nobreak: energia vai e volta dez vezes | não desliga | passou |
|  | nobreak: na bateria, sem informar a carga | não desliga por engano | passou |
|  | nobreak: avisa bateria no fim com carga alta | desliga, o nobreak sabe mais | passou |
|  | nobreak: cabo USB solto | avisa e não desliga | passou |
|  | nobreak: bateria velha | pede a troca no painel | passou |
|  | nobreak: carga que não é número | não desliga nem quebra | passou |
|  | pacote instalado duas vezes | a segunda não muda nada | passou |
|  | pacote sem internet | falha com motivo, e a configuração não muda | passou |
|  | remover pacote que não está instalado | sem erro | passou |
|  | pacote que não existe no catálogo | recusado, o Debian nem é chamado | passou |
|  | nome de pacote com caminho de arquivo | recusado | passou |
|  | instalar pelo firewall reserva | recusado, com aviso de onde fazer | passou |
|  | instalar durante uma atualização do ARGOS | recusado até terminar | passou |
|  | acompanhar tarefa que não existe mais | avisado | passou |
|  | nobreak que desliga com 100% de carga | recusado | passou |
|  | servidor do Nagios com nome no lugar do IP | recusado | passou |
|  | DDNS com nome com espaços | recusado | passou |
|  | DDNS com endereço de servidor com caminho | recusado | passou |
|  | e-mail de aviso com quebra de linha | recusado | passou |
|  | cópias diárias guardadas: zero | recusado | passou |

## Onde outra ferramenta era melhor

| Nº | Situação | Esperado | Resultado |
| --- | --- | --- | --- |
|  | lista bloqueia o domínio e libera um endereço dele | só o liberado e os de baixo abrem | passou |
|  | outra lista bloqueia o que a primeira liberou | continua bloqueado | passou |
|  | outra lista bloqueia o domínio inteiro | a exceção de uma não vale para a outra | passou |
|  | exceção e bloqueio logo abaixo dela, na mesma lista | a exceção cobre o que está abaixo | passou |
|  | exceção, e outra lista bloqueia um nome abaixo dela | só esse nome fica bloqueado | passou |
|  | exceção de lista e o administrador bloqueou o domínio | vence o administrador | passou |
|  | exceção de lista em grupo restrito | não abre o que não foi liberado | passou |
|  | exceção numa lista de golpes | vale dentro da própria lista | passou |
|  | exceção sem bloqueio nenhum acima | nada muda | passou |
|  | exceção do próprio domínio bloqueado | abre inteiro | passou |
|  | exceção no formato RPZ | abre | passou |
|  | exceção para site com busca segura | busca segura continua valendo | passou |
|  | 300 combinações sorteadas de listas, exceções e grupos | o programa de DNS e o registro sempre concordam | passou |
| P32 | lista com linhas que não são sites | puladas e contadas | passou |
| P32 | lista perfeita | nenhuma linha contada | passou |
| P32 | linha de 100 mil letras | pulada e contada, as outras valem | passou |
| P32 | mil linhas estragadas | todas contadas | passou |
| P29 | expediente com almoço, 10h de quarta | filtra | passou |
| P29 | expediente com almoço, 12h30 | livre no almoço | passou |
| P29 | expediente com almoço, 13h em ponto | volta a filtrar | passou |
| P29 | expediente com almoço, 18h01 | livre depois do expediente | passou |
| P29 | expediente com almoço, sábado | livre | passou |
| P29 | segundo período atravessa a meia-noite | vale na madrugada seguinte | passou |
| P29 | segundo período atravessa a meia-noite, na véspera | não vale antes | passou |
| P29 | três períodos no dia | o terceiro vale | passou |
| P29 | períodos que se sobrepõem | sem erro, vale a união | passou |
|  | período escrito sem o fim | recusado | passou |
|  | período com hora 25 | recusado | passou |
|  | período com texto de comando | recusado | passou |
|  | nove períodos extras | recusado | passou |
| P42 | aparelho com IP dado por outro DHCP | o grupo segue o MAC | passou |
| P42 | aparelho trocou de IP | o grupo vai junto | passou |
| P42 | outro aparelho pegou o IP antigo | não herda o grupo | passou |
| P42 | aparelho consulta por IPv6 | mesmo grupo do IPv4 | passou |
| P42 | MAC num grupo e a rede em outro | vence o MAC | passou |
| P42 | MAC num grupo e o IP em outro | vence o MAC | passou |
| P42 | grupo do MAC desligado | vale a política Todos | passou |
| P42 | aparelho ainda não visto na rede | vale a política Todos | passou |
| P42 | o firewall também escolhe o grupo pelo MAC, antes de olhar o IP |  | passou |
| P42 | aparelho dormindo mantém o grupo; outro que responde no mesmo IP toma o lugar |  | passou |
| P42 | aparelho com reserva no DHCP do ARGOS já entra no grupo antes de aparecer na rede |  | passou |
| P42 | mesmo MAC em dois grupos, um em maiúsculas | recusado com o nome dos dois | passou |
| P20 | limpar um site da memória do DNS | limpo, com os subdomínios | passou |
| P20 | limpar com texto que não é site | recusado, nada é executado | passou |
| P20 | limpar com opção de programa no lugar do site | recusado | passou |
| P20 | limpar com o DNS parado | o motivo aparece | passou |
| P02 | DNS travado | reiniciado depois de três perguntas sem resposta | passou |
| P02 | DNS lento uma vez | não é reiniciado | passou |
| P02 | DNS continua travado depois de reiniciar | tenta de novo, sem reiniciar a cada pergunta | passou |
| P02 | DNS normal | ninguém mexe | passou |
| P11 | DNS inundado por um computador, mas trabalhando | não é reiniciado | passou |
| P21 | curinga próprio com um nome que continua com o endereço da internet |  | passou |
| P02 | serviço reiniciado muitas vezes seguidas | o systemd não desiste de nenhum | passou |
| P11 | um aparelho passa do limite de consultas | um aviso por dia com o endereço, sem repetir a cada segundo | passou |

## Em VM: lab/test_situations.sh

| Nº | Verificação | Resultado |
| --- | --- | --- |
| P16 | own record beats a block list | passou |
| P17 | no address of its own in IPv6: empty, never the public one | passou |
| P21 | own wildcard | passou |
| P21 | the exception to it answers from outside | passou |
| P23 | name with an underscore, allowed | passou |
|  | an exception of a list opens the name | passou |
|  | and all under it | passou |
|  | but not its parent | passou |
| P18 | internal domain | passou |
| P32 | lines that are no site are counted | passou |
| P17 | 1000 questions of type A, four computers: never the public answer ({"sent": 1000, "lost": 0, "max_ms": 7, "p50_ms": 1.0, "answers": {"NOERROR 192.168.50.7": 1000}}) | passou |
| P17 | 1000 questions of type AAAA, four computers: never the public answer ({"sent": 1000, "lost": 0, "max_ms": 13, "p50_ms": 1.0, "answers": {"NOERROR": 1000}}) | passou |
| P17 | 1000 questions of type HTTPS, four computers: never the public answer ({"sent": 1000, "lost": 0, "max_ms": 13, "p50_ms": 0.9, "answers": {"NOERROR": 1000}}) | passou |
| P19 | 10 thousand answers, all right ({"sent": 10000, "lost": 0, "max_ms": 834, "p50_ms": 2.3, "answers": {"NOERROR 203.0.113.80": 10000}}) | passou |
| P20 | the old answer goes with the button, without a restart | passou |
| P20 | only root and unbound reach the control socket | passou |
| P42 | the group follows the MAC | passou |
| P42 | the computer changed its address, and is still in the group | passou |
| P42 | the firewall chooses by MAC too | passou |
| P25 | a question to 8.8.8.8 is answered by ARGOS | passou |
| P25 | over TCP too | passou |
| P29 | the second period of the day filters now | passou |
| P29 | outside both, it does not | passou |
| P04 | a site allowed opens | passou |
| P04 | in 1816 ms | passou |
| P04 | no question failed meanwhile ({"sent": 2500, "lost": 0, "max_ms": 2004, "p50_ms": 0.6, "answers": {"NOERROR 192.168.50.7": 2500}}) | passou |
| P05 | 50 records, one after the other: the last answers, same process | passou |
| P05 | no question failed meanwhile ({"sent": 3000, "lost": 0, "max_ms": 2005, "p50_ms": 0.6, "answers": {"NOERROR 192.168.50.7": 3000}}) | passou |
| P06 | outside names answer during the download ({"sent": 900, "lost": 0, "max_ms": 1862, "p50_ms": 657.0, "answers": {"NOERROR 203.0.113.80": 900}}) | passou |
| P06 | the list was still coming | passou |
| P06 | the list ends up loaded | passou |
| P11 | one computer asking 5000 times a second does not stop the others ({"sent": 800, "lost": 0, "max_ms": 72, "p50_ms": 2.4, "answers": {"NOERROR 203.0.113.80": 800}}) | passou |
| P41 | 300 thousand questions from one computer: only its share is answered ({"sent": 299768, "lost": 232233, "max_ms": 4801, "p50_ms": 2077.9, "answers": {"NOERROR 203.0.113.80": 67535}}) | passou |
| P41 | the administrator is told who it is, once | passou |
|  | limit of 1000: 400 questions in 2 seconds, as when a computer starts: nothing is lost ({"sent": 400, "lost": 0, "max_ms": 8, "p50_ms": 1.3, "answers": {"NOERROR 203.0.113.80": 400}}) | passou |
|  | limit of 1000: a router asking for a whole office, 300 a second: nothing is lost ({"sent": 6000, "lost": 0, "max_ms": 13, "p50_ms": 1.4, "answers": {"NOERROR 203.0.113.80": 6000}}) | passou |
|  | limit of 1000: 900 a second, all the time, from one address: nothing is lost ({"sent": 18000, "lost": 0, "max_ms": 26, "p50_ms": 1.5, "answers": {"NOERROR 203.0.113.80": 18000}}) | passou |
|  | limit of 1000: and nobody is told about those three | passou |
|  | limit of 1000: a server with 1500 a second: the excess waits or is lost ({"sent": 22498, "lost": 227, "max_ms": 4027, "p50_ms": 2.8, "answers": {"NOERROR 203.0.113.80": 22271}}) | passou |
|  | limit of 1000: the same server, in the exceptions: nothing is lost ({"sent": 22500, "lost": 0, "max_ms": 56, "p50_ms": 3.4, "answers": {"NOERROR 203.0.113.80": 22500}}) | passou |
| P11 | the DNS was not restarted for being busy | passou |
| P13 | memory steady under the same load (225 MB, then 225 MB) | passou |
| P12 | the same questions before the disk is busy ({"sent": 1500, "lost": 0, "max_ms": 4, "p50_ms": 1.3, "answers": {"NOERROR 203.0.113.80": 1500}}) | passou |
| P12 | busy disk, the own names answer ({"sent": 2000, "lost": 0, "max_ms": 6, "p50_ms": 0.9, "answers": {"NOERROR 192.168.50.7": 2000}}) | passou |
| P12 | busy disk, the names answer ({"sent": 2000, "lost": 0, "max_ms": 14, "p50_ms": 2.1, "answers": {"NOERROR 203.0.113.80": 2000}}) | passou |
| P01 | servidor.lan without internet ({"sent": 150, "lost": 0, "max_ms": 3, "p50_ms": 0.7, "answers": {"NOERROR 192.168.50.7": 150}}) | passou |
| P01 | www.meu.example without internet ({"sent": 150, "lost": 0, "max_ms": 5, "p50_ms": 0.7, "answers": {"NOERROR 192.168.50.7": 150}}) | passou |
| P01 | pc{n}.rede.interna without internet ({"sent": 150, "lost": 0, "max_ms": 4, "p50_ms": 1.5, "answers": {"NOERROR 10.9.9.9": 150}}) | passou |
| P01 | and the internet is back by itself | passou |
| P02 | killed, back in 4 s | passou |
| P02 | hung, back in 27 s | passou |
| P02 | and the log says it | passou |
| P09 | short of memory, the DNS goes last | passou |
| P37 | computers that ask in strange ways get addresses ({'sem dizer nada': '192.168.50.134', 'nome com acento e sinais': '192.168.50.135', 'nome gigante': '192.168.50.136', 'pede IP de outra rede': '192.168.50.137', 'nome repetido 1': '192.168.50.138', 'nome repetido 2': '192.168.50.139', 'nome vazio': '192.168.50.140', 'identificador estranho': '192.168.50.141'}) | passou |
| P10 | 500 leases in 15 s | passou |
| P10 | the names answer meanwhile ({"sent": 1200, "lost": 0, "max_ms": 7, "p50_ms": 1.6, "answers": {"NOERROR 203.0.113.80": 1200}}) | passou |
| P10 | the DNS did not restart | passou |
| P34 | another range added: the address stays | passou |
| P38 | the second network has its own range | passou |
| P34 | the range removed: the address stays | passou |
| P33 | a reservation wins at the next renewal | passou |
| P36 | the card came up 60 s after the service | passou |
|  | AppArmor stopped nothing | passou |

## Em VM: lab/test_uninstall.sh

| Nº | Verificação | Resultado |
| --- | --- | --- |
| P64 | the file is not ARGOS: stops and says why | passou |
| P64 | the file is not ARGOS: network, DNS and firewall as they were | passou |
| P64 | answers refused: stops and says why | passou |
| P64 | answers refused: network, DNS and firewall as they were | passou |
| P64 | the panel does not open: stops and says why | passou |
| P64 | the panel does not open: network, DNS and firewall as they were | passou |
| P64 | another program has port 53: stops and says why | passou |
| P64 | another program has port 53: network, DNS and firewall as they were | passou |
| P64 | installation interrupted half way: as it was | passou |
| P64 | the terminal was closed half way: as it was | passou |
|  | after five failures, it installs | passou |
|  | and the panel answers | passou |
| P63 | it is removed | passou |
| P63 | no package of the owner left, only the clock was traded | passou |
| P63 | the names go back to the resolver of before, at once | passou |
| P63 | something still sets the clock | passou |
| P63 | after a restart, network, DNS and firewall as before ARGOS | passou |
| P63 | installed again over the configuration that was kept | passou |
| P63 | with the same site and user | passou |
| P63 | and a minute later it was never restarted | passou |
