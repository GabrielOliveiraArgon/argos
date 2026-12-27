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
