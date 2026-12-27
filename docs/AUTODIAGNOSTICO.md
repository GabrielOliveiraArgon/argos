# Autodiagnóstico

A tela confere a configuração, o equipamento e a rede a cada minuto. Diz o que está errado, o efeito, como resolver e onde. Corrige sozinha só o que é seguro.

## O que acha

| Área | Situações |
| --- | --- |
| Internet | link fora do ar com a causa (cabo, modem, PPPoE, IP não entregue, operadora ou só o endereço de teste), link com perda, link sem gateway, gateway errado, porta do link desligada |
| Rede e DHCP | outro DHCP na rede, IP repetido entre aparelhos, aparelho com o IP do firewall, faixa fora da rede ou sobreposta, faixa que entrega o IP do firewall, IPs acabando, cabo solto, porta em meio duplex, pacotes corrompidos, placa que sumiu, rota errada ou repetida |
| Regras e redirecionamentos | regra repetida, regra que nunca é usada, grupo vazio, link desligado, painel aberto demais, mesma porta duas vezes, destino que não existe ou não responde, destino dentro da faixa do DHCP |
| Sites e DNS | DNS sem responder, DNS que pergunta para si mesmo, site liberado e bloqueado ao mesmo tempo, liberação ou bloqueio sem efeito, grupo restrito sem site liberado, computador em dois grupos, lista com falha |
| Dois firewalls | sem resposta, configurações diferentes, relógios diferentes, versões diferentes, dois no comando, mesmo IP nos dois, IP virtual errado, cabo do sincronismo |
| VPN e serviços | VPN fora do ar, VPN sem regra, pacote que falta, DDNS, certificado vencendo, cópia diária, avisos não entregues |
| Equipamento | disco, memória, temperatura, tabela de conexões, data errada, relógio sem sincronismo, serviço parado, arquivo do ARGOS mexido, regras mexidas direto no Linux |

Vários avisos da mesma causa viram um só, com os outros listados dentro.

## O que faz

| Tipo | O quê |
| --- | --- |
| Corrige sozinho | religa DNS, DHCP, registro e serviços da dupla; recarrega regras apagadas ou mexidas; religa o repasse do Linux; refaz arquivo do ARGOS mexido e guarda a versão mexida em `/var/lib/argos/altered` |
| Só com o seu clique | tudo que muda regra, bloqueio, IP ou acesso. O botão prepara a alteração, que passa por revisar, aplicar e confirmar em 60 segundos |
| Só explica | cabo, modem, operadora, equipamento, aparelho com IP errado |

A correção automática só carrega de novo a configuração já confirmada. Espera o defeito durar 45 segundos, tenta no máximo 3 vezes por hora (na hora, depois de 5 e de 15 minutos), avisa se não conseguir, e não age com alteração em teste, atualização em andamento ou nos 2 minutos após ligar. Pode ser desligada na tela.

**Por que não funciona?** segue o caminho de um aparelho até um site, ou de fora até um redirecionamento, e mostra onde para. Ao editar qualquer tela, um conflito novo aparece antes de aplicar.

**Relatório para o suporte** troca nomes, sites, IPs públicos e e-mails por "oculto-1", "oculto-2". Nada é enviado: a pessoa baixa e manda.

## Testes

São três contagens separadas.

| Contagem | Quantidade |
| --- | --- |
| Situações distintas escritas à mão | 203: 57 defeitos de configuração, 137 casos de rede, correção, caminho, relatório e quebras de propósito, 9 da tela |
| Casos gerados por programa | 56.229, nenhuma falha |
| Verificações em máquina virtual, com tráfego de verdade | 139: 123 na última rodada completa (72 com um firewall, 51 no par) e 16 das melhorias seguintes, nenhuma falha |

### Casos gerados

Um gerador monta escritórios inteiros ao acaso (1 a 3 links, várias redes, DHCP, regras, redirecionamentos, grupos de sites, VPN, um ou dois firewalls). Cada caso tem uma semente: o mesmo número monta sempre o mesmo escritório. São 57 defeitos plantáveis, sempre em nomes, IPs e posições diferentes.

| Família | O que faz | Resultado esperado | Casos | Falhas |
| --- | --- | --- | --- | --- |
| Sadios | escritório sem defeito, visto pelos dois firewalls | nenhum aviso | 9.737 | 0 |
| Um defeito | cada um dos 57 defeitos, sozinho | o aviso certo, e nenhum outro | 19.474 | 0 |
| Defeitos juntos | de 2 a 5 defeitos, quase todas misturas diferentes | exatamente os avisos daqueles defeitos | 10.611 | 0 |
| Regras | 2 a 9 regras que se escondem de todo jeito, comparadas com uma leitura simples escrita à parte | regra dita sem efeito não tem efeito, e a decisão de cada conexão é a mesma | 12.610 | 0 |
| Caminho | 1.500 misturas de aparelho bloqueado, site bloqueado, regra, link e destino | aponta o primeiro defeito do caminho | 1.500 | 0 |
| Agrupamento | 2.000 misturas de avisos | nenhum aviso se perde ao juntar | 2.000 | 0 |
| Botão no navegador | a correção feita pela tela e pelo programa de teste | resultados iguais, e apertar duas vezes não muda nada | 297 | 0 |

Em cada caso com botão Corrigir, o teste aplica a correção e confere: o aviso some, nenhum novo aparece, só um item da configuração muda, e repetir não muda mais nada.

Não foram usados Hypothesis nem Z3: numa lista de regras, as pontas e os vizinhos de cada faixa de IP e porta são poucos pontos e bastam para provar a resposta. Assim nada novo entra na instalação.

Para repetir ou rodar mais: `python tests/test_analysis.py INÍCIO QUANTIDADE`, e `python tests/ui/proposals.py 1 200 | node tests/ui/propose.mjs`.

### Situações escritas à mão

| Grupo | Situações |
| --- | --- |
| Correção automática | serviço parado; serviço que pisca (não mexe); que nunca volta (3 tentativas, um aviso só, um dia inteiro acompanhado); que volta e cai de novo; correção desligada; alteração em teste; atualização em andamento; logo após ligar; correção que quebra no meio; correção repetida; pessoa aplicando ao mesmo tempo, 30 vezes seguidas |
| No meio de outra operação | conferência sem parar enquanto alguém aplica, confirma, desfaz, conserta e falha; conferência que atravessa uma mudança recomeça; depois de cada mudança, o problema precisa durar de novo; nada é avisado durante atualização |
| Reinício do ARGOS | as tentativas e os avisos já dados ficam em disco, então um ciclo de reinício e correção para na terceira tentativa; relógio errado, arquivo danificado e disco que não grava |
| Diagnóstico quebrado de propósito | cada uma das 11 verificações e das 11 peças internas, uma por vez: as outras verificações rodam, e editar, validar, aplicar e confirmar seguem funcionando; 200 pedidos ao mesmo tempo não travam o painel |
| Rede | link fora por cada uma das 5 causas; perda; placa ausente, sem cabo, em meio duplex, com pacotes corrompidos antigos e novos; IP repetido em 7 sequências, com as que não são defeito (troca de placa, aparelho que assume um IP livre); IP do firewall em outro aparelho; redirecionamento mudo; IPs acabando em 4 níveis; DNS em 5 respostas diferentes |
| Equipamento | cada limite logo abaixo e em cima; data errada; regras mexidas; repasse desligado; serviço parado de propósito no reserva (não acusa) |
| Por que não funciona? | 11 jeitos de colar um endereço; 9 textos sem sentido; aparelho por IP, MAC e nome; cada causa sozinha; 8 motivos do filtro; visitante e aparelho não aprovado; mesma rede e entre redes; grupo restrito; redirecionamento |
| Relatório | uma marca plantada em cada nome, texto e senha de uma configuração cheia: nenhuma aparece |
| Tela (D01 a D09 em `tests/ui/humano.mjs`) | conflito avisado antes de aplicar e descartado; corrigir, conferir, aplicar e desfazer com volta idêntica; 12 cliques seguidos; falta de confirmação; queda de energia no meio; duas pessoas corrigindo a mesma coisa; ignorar e voltar a avisar; textos maliciosos; relatório |
| Todas as telas | computador e celular, claro e escuro, sem dados, com falha do serviço e com usuário de consulta |

### Máquinas virtuais

Debian 13 instalado do zero, firewall com 1 GB, dois provedores de teste, dois computadores na rede.

| O que foi feito | Esperado | Resultado |
| --- | --- | --- |
| Instalação nova, um firewall e par | nenhum problema grave inventado | passou |
| 16 conjuntos de regras ao acaso, 128 conexões reais (38 abriram, 90 não) | "por que não funciona?" responde o que o firewall fez, e regra dita sem efeito não conta pacote | passou, 128 de 128 |
| Site bloqueado, aparelho bloqueado, IP direto em grupo restrito, porta fechada | aponta a causa, e a conexão falha de verdade | passou |
| Outro DHCP ligado na rede e retirado | acha com o MAC, depois some | achou em 11 s |
| Aparelho com o IP do firewall, e corrigido | acha com o MAC, depois some | achou em 3 s |
| Dois aparelhos com o mesmo IP | acha | achou em 24 s |
| Redirecionamento para aparelho desligado, depois ligado | acha, depois some | achou em 8 s |
| Cabo do link solto; só o endereço de teste mudo; operadora fora; todos os links fora | a causa certa em cada um, e nada acusado depois | passou |
| Regra repetida: aplicar o botão Corrigir | o que abria e o que não abria continua igual | passou |
| Desfazer | configuração e tráfego de antes | passou |
| Parar DNS e DHCP | voltam | 14 s e 2 a 3 s, pela vigilância que já existia |
| Desligar o repasse do Linux; apagar as regras; parar o registro; mexer num arquivo | volta sozinho e entra no histórico | 70 a 92 s |
| Par: parar conexões, keepalived e registro, no reserva e no principal | volta sozinho | 70 a 84 s |
| Serviço que nunca sobe (esperas entre tentativas encurtadas no teste) | desiste em 3, avisa uma vez, internet não cai | passou |
| Par: principal desligado da tomada com o DNS parado | outro assume, uma causa só na tela, e nada acusado depois que volta | passou |
| Par: cabo do sincronismo solto | aponta o cabo | passou |
| Regras trocadas sem parar durante 150 segundos, com conferências ao mesmo tempo: 279 trocas com um firewall, 327 no par | ninguém é acusado de mexer nas regras, nem durante, nem depois | passou |
| Reiniciar o ARGOS depois de ele desistir de um serviço | não ganha tentativas novas | passou |
| Teste do DNS de cada minuto | não aparece em Registros | passou |
| Arquivos do Autodiagnóstico estragados, um de cada vez (3) | o ARGOS sobe, internet e DNS funcionam, uma alteração entra, o painel avisa, e tudo volta com o arquivo certo | passou |
| Cada verificação repetida sem parar por 25 s, com um computador perguntando 40 nomes por segundo, e as mais pesadas também com perto de 300 | nenhum nome sem resposta | passou: a pior resposta levou 30 ms, contra 22 ms sem verificação nenhuma |
| Ignorar no principal | vale no reserva, que não deixa mudar a escolha | passou |

Uma conferência completa leva 5 s com um firewall e 7 s no par. O serviço inteiro do ARGOS usou de 127 a 142 MB no firewall de 1 GB, e de 1,5% a 3% de um processador.

A rodada completa foi feita depois das correções da revisão. Depois dela, a comparação de regras ficou mais rápida e o ARGOS passou a subir sem o Autodiagnóstico: essas duas mudanças têm os testes próprios acima e a suíte inteira, e a rodada completa não foi repetida.

Para repetir: `PART=diag1` (um firewall) e `PART=diag` (dois) com `ARGOS_LAB_LIMIT=3600 lab/lab.py turn NOME lab/test_all.sh NOME`.

### Defeitos achados pelos testes e corrigidos

| Situação | O que acontecia | Como ficou |
| --- | --- | --- |
| Provedor de DNS que recusa a pergunta sobre a raiz | dizia que o DNS estava parado, com os sites abrindo | pergunta um nome novo, que nenhuma memória responde |
| Lista de bloqueio removida depois de falhar | o aviso de falha continuava | só fala das listas cadastradas |
| Conferir logo após aplicar, com dois firewalls | dizia que as configurações estavam diferentes durante a cópia | espera a cópia terminar |
| Regra "todos menos" com IPv4 e IPv6 | podia dizer que uma regra não escondia a outra | considera as duas famílias |
| Arquivo refeito sozinho | continuava na tela por até 10 minutos e podia ser refeito de novo | confere tudo logo após corrigir |
| Bloqueio antigo nos registros | "por que não funciona?" citava bloqueio de antes da mudança, ou de outra porta | só usa registros da configuração em vigor e da porta perguntada |
| IP repetido já resolvido | o aviso ficava 15 minutos | some ao conferir de novo |
| Link que acabou de voltar | sugeria trocar o endereço de teste | espera o link terminar de voltar |
| Várias pessoas apertando Verificar agora | uma fila de conferências | todas recebem a mesma |
| Conferência no meio de um Aplicar | acusava alguém de mexer nas regras, recarregava 3 vezes e avisava, sem defeito nenhum | regras e arquivo são lidos com o motor parado, e a referência é refeita depois de cada conserto |
| Falha na análise da configuração | o painel não deixava editar mais nada | o aviso é um extra: a falha vai para o registro, e a edição segue |
| Verificação que falhou | o problema que ela via era dado como corrigido | só conta como corrigido o que foi conferido |
| Reiniciar o ARGOS | zerava o limite de tentativas | o limite continua valendo |
| Teste do DNS de cada minuto | enchia Registros e os totais com 1.440 linhas por dia | fica de fora |
| Grupo sem registro de sites | "por que não funciona?" dizia que o aparelho não perguntou pelo site | não diz nada sobre isso |

## Limites

- Regra trocada direto no Linux por outra na mesma cadeia passa: a conferência conta as regras, não compara o texto.
- "Por que não funciona?" testa o destino a partir do firewall, em TCP. Um site que recusa só aquele aparelho aparece como livre.
- IP repetido entre dois aparelhos só aparece depois que os dois falam na rede, e pode levar minutos.
- Outro DHCP é procurado ao apertar Verificar agora e uma vez por dia.
- Meio duplex, pacotes corrompidos, temperatura, PPPoE e nobreak foram testados com dados simulados, não em equipamento real.
- Correções conferidas num par de VMs, não em máquinas físicas.

## Comparação

Consulta à documentação em 27/12/2026. "Não encontrei" quer dizer que a documentação não mostra, não que não exista.

| | ARGOS | pfSense | OPNsense | AdGuard Home | Pi-hole |
| --- | --- | --- | --- | --- | --- |
| Ferramentas de teste | caminho inteiro numa pergunta só | [uma ferramenta para cada teste](https://docs.netgate.com/pfsense/en/latest/diagnostics/index.html) | ferramentas separadas | [confere um nome no filtro](https://adguard-dns.io/kb/adguard-home/faq) | comando `pihole -d` |
| Regra sem efeito ou repetida | acha e explica | [roteiro para conferir à mão](https://docs.netgate.com/pfsense/en/latest/troubleshooting/firewall.html) | [mostra o uso de cada regra](https://docs.opnsense.org/manual/firewall.html); aviso automático não encontrei | não se aplica | não se aplica |
| Conserta sozinho | serviços, regras e arquivos, já ligado, com limite de tentativas | religa os serviços escolhidos, com o [pacote Service Watchdog](https://forum.netgate.com/post/413976) | religa serviços com o [Monit](https://docs.opnsense.org/manual/monit.html), depois de configurar os testes | não encontrei | não encontrei |
| Avisa conflito antes de aplicar | sim | não encontrei | não encontrei | não encontrei | não encontrei |
| Confere o próprio sistema | arquivos, serviços e regras em uso | não encontrei | [auditoria de pacotes e versões](https://docs.opnsense.org/manual/firmware.html) | não encontrei | [mensagens de diagnóstico do DNS](https://docs.pi-hole.net/ftldns/dnsmasq_warn/) |
| Relatório para suporte | sem senhas, nomes, sites nem IPs públicos | [arquivo com as senhas removidas](https://docs.netgate.com/pfsense/en/latest/releases/2-2-3.html) | não encontrei | não encontrei | `pihole -d`, com envio opcional |

Onde os outros estão à frente: pfSense e OPNsense têm muitos anos de uso em produção e mais ferramentas avulsas de rede.
