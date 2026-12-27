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
| Situações distintas escritas à mão | @SITUACOES@ |
| Casos gerados por programa | @GERADOS@ |
| Verificações em máquina virtual, com tráfego de verdade | @VM@ |

### Casos gerados

Um gerador monta escritórios inteiros ao acaso (1 a 3 links, várias redes, DHCP, regras, redirecionamentos, grupos de sites, VPN, um ou dois firewalls). Cada caso tem uma semente: o mesmo número monta sempre o mesmo escritório. São 57 defeitos plantáveis, sempre em nomes, IPs e posições diferentes.

| Família | O que faz | Resultado esperado | Casos | Falhas |
| --- | --- | --- | --- | --- |
| Sadios | escritório sem defeito, visto pelos dois firewalls | nenhum aviso | 2.866 | 0 |
| Um defeito | cada um dos 57 defeitos, sozinho | o aviso certo, e nenhum outro | 14.279 | 0 |
| Defeitos juntos | de 2 a 5 defeitos, 7.775 misturas diferentes | exatamente os avisos daqueles defeitos | 7.835 | 0 |
| Regras | 2 a 9 regras que se escondem de todo jeito, comparadas com uma leitura simples escrita à parte | regra dita sem efeito não tem efeito, e a decisão de cada conexão é a mesma | 9.223 | 0 |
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
| Rede | link fora por cada uma das 5 causas; perda; placa ausente, sem cabo, em meio duplex, com pacotes corrompidos antigos e novos; IP repetido em 7 sequências, com as que não são defeito (troca de placa, aparelho que assume um IP livre); IP do firewall em outro aparelho; redirecionamento mudo; IPs acabando em 4 níveis; DNS em 5 respostas diferentes |
| Equipamento | cada limite logo abaixo e em cima; data errada; regras mexidas; repasse desligado; serviço parado de propósito no reserva (não acusa) |
| Por que não funciona? | 11 jeitos de colar um endereço; 9 textos sem sentido; aparelho por IP, MAC e nome; cada causa sozinha; 8 motivos do filtro; visitante e aparelho não aprovado; mesma rede e entre redes; grupo restrito; redirecionamento |
| Relatório | uma marca plantada em cada nome, texto e senha de uma configuração cheia: nenhuma aparece |
| Tela (D01 a D09 em `tests/ui/humano.mjs`) | conflito avisado antes de aplicar e descartado; corrigir, conferir, aplicar e desfazer com volta idêntica; 12 cliques seguidos; falta de confirmação; queda de energia no meio; duas pessoas corrigindo a mesma coisa; ignorar e voltar a avisar; textos maliciosos; relatório |
| Todas as telas | computador e celular, claro e escuro, sem dados, com falha do serviço e com usuário de consulta |

### Máquinas virtuais

Debian 13 instalado do zero, firewall com 1 GB, dois provedores de teste, dois computadores na rede.

@TABELAVM@

Para repetir: `PART=diag1` (um firewall) e `PART=diag` (dois) com `ARGOS_LAB_LIMIT=3600 lab/lab.py turn NOME lab/test_all.sh NOME`.

### Defeitos achados pelos testes e corrigidos

| Situação | O que acontecia | Como ficou |
| --- | --- | --- |
| Provedor de DNS que recusa a pergunta sobre a raiz | dizia que o DNS estava parado, com os sites abrindo | pergunta um nome novo, que nenhuma memória responde |
| Lista de bloqueio removida depois de falhar | o aviso de falha continuava | só fala das listas cadastradas |
| Conferir logo após aplicar, com dois firewalls | dizia que as configurações estavam diferentes durante a cópia | espera a cópia terminar |
| Regra "todos menos" com IPv4 e IPv6 | podia dizer que uma regra não escondia a outra | considera as duas famílias |
@DEFEITOS@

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
