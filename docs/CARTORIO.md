# Perfil de cartório

Dados em `argos/data/cartorio.json`. Só há domínios públicos; o que é de um único cartório é cadastrado no painel.
A fonte de cada domínio está no JSON. "Lista em uso" quer dizer que veio da prática, sem documento oficial.

| Grupo | Nível | Ligado | Só no modo restrito | Domínios (com subdomínios) |
| --- | --- | --- | --- | --- |
| Governo e Justiça | obrigatório | sim | não | gov.br, jus.br |
| Registro civil (CRC, IdRC, ON-RCPN) | obrigatório | sim | não | registrocivil.org.br, onrcpn.org.br, arpenbrasil.org.br, proclamas.org.br |
| Notas (e-Notariado, CENSEC) | obrigatório | sim | não | e-notariado.org.br, censec.org.br, notariado.org.br |
| Registro de imóveis (ONR, RI Digital, CNIB, penhora) | obrigatório | sim | não | onr.org.br, registrodeimoveis.org.br, ridigital.org.br, oficioeletronico.com.br, penhoraonline.org.br, indisponibilidade.org.br, registradores.org.br, irib.org.br |
| Títulos e documentos e pessoas jurídicas | obrigatório | sim | não | rtdbrasil.org.br, onrtdpj.org.br, irtdpjbrasil.org.br |
| Protesto (CENPROT) | obrigatório | sim | não | cenprotnacional.org.br, pesquisaprotesto.com.br, protestodetitulos.org.br |
| SERP | obrigatório | sim | não | registros.org.br, onserp.org.br |
| Centrais e entidades de São Paulo | depende do estado | não | não | arpensp.org.br, cdtsp.com.br, protestosp.com.br, anoregsp.org.br, cartoriosp.com.br, cnbsp.org.br |
| Certificação digital ICP-Brasil e listas de revogação | obrigatório | sim | não | acsoluti.com.br, validcertificadora.com.br, outralcr.com.br, certisign.com.br, acsafeweb.com.br, syngularid.com.br, digitalsigncertificadora.com.br, lcr.certificados.com.br, certificadodigital.com.br, acdigital.com.br, soluti.com.br, safeweb.com.br, bry.com.br, birdid.com.br, safeid.com.br, acbr.org.br |
| Assinatura no navegador (Web PKI) | obrigatório | sim | não | webpkiplugin.com, lacunasoftware.com, r.pn.vg |
| Verificação dos certificados de sites (OCSP e LCR) | obrigatório | sim | não | lencr.org, letsencrypt.org, pki.goog, globalsign.com, amazontrust.com, sectigo.com, usertrust.com, thawte.com, digicert.com |
| Correios | opcional | sim | não | correios.com.br |
| Consulta de documentos de Portugal | opcional | não | não | eportugal.gov.pt |
| Suporte remoto (AnyDesk e TeamViewer) | opcional | sim | não | anydesk.com, teamviewer.com |
| Antivírus | opcional | sim | não | eset.com, nod32.com, mcafee.com, mcafeeasap.com, bitdefender.com, bitdefender.com.br, bitdefender.net, norton.com, symantec.com, trendmicro.com, trendsecure.com, kaspersky.com, kaspersky.com.br |
| Todo o .org.br | opcional | sim | sim | org.br |
| Windows e Microsoft | opcional | sim | sim | microsoft.com, msftconnecttest.com, msftncsi.com, windows.com, windows.net, windowsupdate.com |
| Google e Gmail | opcional | sim | sim | google.com, google.com.br, gmail.com, googleapis.com, googleusercontent.com, gstatic.com, ggpht.com, gvt1.com, google-analytics.com |
| E-mail UOL e Outlook | opcional | sim | sim | uol.com.br, imguol.com, imguol.com.br, webmail-seguro.com.br, outlook.live.com |
| Serviços de apoio usados pelos sites | opcional | sim | sim | amazonaws.com, adobe.com, jsdelivr.net, code.jquery.com, hcaptcha.com, cdnjs.cloudflare.com, challenges.cloudflare.com |

## Como aplicar
- `allow[]`: `id`, `name`, `level` (required, optional, depends), `default`, `strict_only`, `states` (só em depends), `note`, `domains` (domínio: fonte).
- Grupos com `strict_only: false` ligados vão para `DnsPolicy.allowed_domains`, que vence qualquer lista de bloqueio.
- Grupos com `strict_only: true` são amplos: qualquer pessoa hospeda páginas neles. Só servem ao modo restrito (tudo
  bloqueado, menos o liberado) e **não podem vencer as listas de golpes**. Não coloque em `allowed_domains` no modo comum.
- Um grupo `depends` liga quando o estado do cartório está em `states`.
- `block.rules[]`: entradas de `firewall.rules`. Ponha antes da regra que libera a rede interna; `interfaces` é preenchido na instalação.
- `block.dns`: campos de `Dns`. `block.blocklists`: ids de `blocklists.json`.
- `block.suggested`: sugestões, desligadas até alguém escolher. `keep_services`: não bloquear por padrão.
- `ports[]`: saídas fora de 80/443, necessárias só se a saída da rede for restrita. `confirmed: false` não tem fonte oficial.

## Limites
- O modo restrito precisa de suporte em `DnsPolicy`, que ainda não tem esse campo no modelo.
- DNS não enxerga o caminho da URL. Uma liberação por trecho de endereço vira a liberação do domínio que o hospeda.
- Bancos, sistemas de gestão e centrais de outros estados não estão no perfil.
