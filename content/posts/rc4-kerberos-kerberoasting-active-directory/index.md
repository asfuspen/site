---
title: "Quem ainda pede ticket Kerberos com RC4 no seu domínio"
date: 2026-12-02
draft: false
description: "Depois da mudança ligada ao CVE-2026-20833, o controlador de domínio deixou de assumir RC4 para contas sem tipo de criptografia definido. Como encontrar o RC4 que sobrou com o evento 4769 e KQL no Microsoft Sentinel, e por que isso também é caça a Kerberoasting."
summary: "O RC4 saiu do padrão do Kerberos no Active Directory. Como achar quem ainda recebe tickets com ele e separar dependência legada de Kerberoasting."
categories: ["Detecção"]
tags: ["kql", "sentinel", "active directory", "kerberos", "rc4", "kerberoasting"]
series: ["Detecções com KQL"]
nivel: "intermediario"
mitre:
  - { tatica: "TA0006", tecnica: "T1558.003", nome: "Kerberoasting" }
---

Em janeiro de 2026 a Microsoft publicou o artigo [KB5073381](<https://support.microsoft.com/help/5073381>), sobre o uso de RC4 pelo KDC na emissão de tickets para contas de serviço, ligado ao CVE-2026-20833. O artigo descreve três fases. As atualizações de 13 de janeiro de 2026 trouxeram eventos de auditoria e a chave de registro `RC4DefaultDisablementPhase`. As de 14 de abril de 2026 mudaram o valor padrão de `DefaultDomainSupportedEncTypes` usado pelo KDC para "AES-SHA1 only: 0x18" nas contas sem `msds-SupportedEncryptionTypes` definido, ainda com reversão manual. E, segundo o texto, as atualizações lançadas a partir de julho de 2026 removem o suporte à chave `RC4DefaultDisablementPhase` e ativam a fase de imposição.

Em dezembro, com os controladores de domínio atualizados, o RC4 que ainda aparece nos tickets de serviço vem de configuração explícita: uma conta com RC4 no `msDS-SupportedEncryptionTypes` ou um `DefaultDomainSupportedEncTypes` que inclui RC4. Às vezes foi alguém que reabriu a porta para um sistema legado. Às vezes é exatamente o que um atacante procura. Este artigo mostra como enxergar os dois casos com o evento 4769 no Microsoft Sentinel.

## Por que RC4 interessa a quem ataca

A técnica [Kerberoasting (T1558.003)](<https://attack.mitre.org/techniques/T1558/003/>), da tática Credential Access, parte de uma premissa simples: qualquer conta com um TGT válido pode pedir ao controlador de domínio um ticket de serviço para qualquer SPN. O MITRE ATT&CK explica que partes desses tickets podem ser cifradas com RC4 e que o hash da conta de serviço associada ao SPN funciona como chave, o que deixa o ticket exposto a força bruta offline. Se a senha da conta de serviço cair, o atacante ganha acesso válido para persistência, escalação de privilégio e movimento lateral.

A primeira mitigação listada pelo ATT&CK (M1041) é habilitar a criptografia AES no Kerberos no lugar do RC4 sempre que possível. As outras duas são senhas longas para contas de serviço, de preferência com 25 caracteres ou mais, ou o uso de Group Managed Service Accounts (M1027), e privilégio mínimo para essas contas (M1026).

A estratégia de detecção listada na mesma página, DET0157, observa pedidos de ticket de serviço no evento 4769 com RC4 (etype 0x17) e contas pedindo um volume incomum de tickets. É esse o ponto de partida das consultas abaixo.

## O que o evento 4769 mostra

O evento [4769, "A Kerberos service ticket was requested"](<https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769>), é registrado no controlador de domínio a cada pedido de ticket de serviço. Os campos que importam aqui:

| Campo no evento | Nome no XML | Significado |
|---|---|---|
| Account Name | `TargetUserName` | Conta que pediu o ticket. Contas de computador terminam com `$` |
| Service Name | `ServiceName` | Conta ou computador para o qual o ticket foi pedido |
| Client Address | `IpAddress` | IP de onde veio o pedido |
| Ticket Encryption Type | `TicketEncryptionType` | Suíte criptográfica usada no ticket emitido |
| Failure Code | `Status` | Resultado do pedido, `0x0` quando o ticket foi emitido |

Na tabela de tipos da mesma página, `0x17` é RC4-HMAC, enquanto `0x11` e `0x12` são AES128 e AES256. A página da Microsoft sobre [detectar e remediar RC4 no Kerberos](<https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos>) faz um alerta útil: no atributo `msDS-SupportedEncryptionTypes`, o mesmo número 0x17 tem outro significado (uma combinação de DES, RC4 e AES 256). Não misture as duas tabelas ao ler os resultados.

Na tabela [SecurityEvent](<https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityevent>) do Sentinel, `TicketEncryptionType` não existe como coluna. O valor fica dentro da coluna `EventData`, em XML, e precisa ser extraído na consulta.

## Inventário: quais serviços ainda recebem RC4

A primeira consulta lista, por serviço, os tickets emitidos com RC4 nos últimos sete dias, com as contas e os IPs que pediram.

```kql
// Alessandro: consulta ainda não executada em ambiente real, validar antes de publicar
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4769
| extend EventXml = parse_xml(EventData)
| mv-apply DataItem = EventXml.EventData.Data on (
    summarize Fields = make_bag(bag_pack(tostring(DataItem["@Name"]), tostring(DataItem["#text"])))
)
| extend TicketEncryption = tostring(Fields.TicketEncryptionType),
         TicketStatus = tostring(Fields.Status),
         TargetService = tostring(Fields.ServiceName),
         Requester = tostring(Fields.TargetUserName),
         ClientIp = tostring(Fields.IpAddress)
| where TicketStatus == "0x0" and TicketEncryption == "0x17"
| summarize Tickets = count(),
            Requesters = make_set(Requester, 20),
            ClientIps = make_set(ClientIp, 20)
    by TargetService, DomainController = Computer
| sort by Tickets desc
```

Cada linha é uma conta de serviço que aceita RC4. Para cada uma, confira o `msDS-SupportedEncryptionTypes`. A página de remediação mostra como ler o atributo pelo Editor de Atributos do Active Directory Users and Computers, com os recursos avançados habilitados, ou com `Get-ADObject` pedindo a propriedade `msDS-SupportedEncryptionTypes`. Ela também aponta dois scripts do repositório microsoft/Kerberos-Crypto, no GitHub, `Get-KerbEncryptionUsage.ps1` (que aceita `-Encryption RC4`) e `List-AccountKeys.ps1`, que fazem esse levantamento a partir do log de eventos.

<!-- Alessandro: se você já fez esse inventário, conte quantos serviços apareceram e de que tipo eram (aplicação legada, appliance, conta de serviço antiga), sem dados que identifiquem o ambiente. -->

## Caça: uma conta pedindo RC4 para vários serviços

Uma aplicação legada costuma pedir ticket sempre para os mesmos poucos serviços. Uma ferramenta de Kerberoasting faz o contrário: a mesma conta, a partir do mesmo IP, pede tickets para muitos SPNs em pouco tempo. A segunda consulta procura esse padrão.

```kql
// Alessandro: consulta ainda não executada em ambiente real, validar antes de publicar
let ServiceThreshold = 5;
SecurityEvent
| where TimeGenerated > ago(1d)
| where EventID == 4769
| extend EventXml = parse_xml(EventData)
| mv-apply DataItem = EventXml.EventData.Data on (
    summarize Fields = make_bag(bag_pack(tostring(DataItem["@Name"]), tostring(DataItem["#text"])))
)
| extend TicketEncryption = tostring(Fields.TicketEncryptionType),
         TicketStatus = tostring(Fields.Status),
         TargetService = tostring(Fields.ServiceName),
         Requester = tostring(Fields.TargetUserName),
         ClientIp = tostring(Fields.IpAddress)
| where TicketStatus == "0x0" and TicketEncryption == "0x17"
| where TargetService !endswith "$" and TargetService != "krbtgt"
| summarize DistinctServices = dcount(TargetService),
            Services = make_set(TargetService, 50),
            FirstSeen = min(TimeGenerated),
            LastSeen = max(TimeGenerated)
    by Requester, ClientIp, bin(TimeGenerated, 1h)
| where DistinctServices >= ServiceThreshold
| sort by DistinctServices desc
```

Duas escolhas aqui são minhas, e não valores oficiais. O limite de cinco serviços distintos por hora é um ponto de partida para ajustar depois de olhar o histórico do ambiente. A exclusão de serviços terminados em `$` (contas de computador) e do `krbtgt` parte da ideia de que o alvo típico de Kerberoasting é a conta de usuário usada como conta de serviço; se o inventário anterior mostrar algo diferente no seu domínio, remova o filtro.

<!-- Alessandro: informe aqui qual limite funcionou melhor no seu ambiente depois de validar a consulta. -->

As duas consultas dependem de os eventos 4769 dos controladores de domínio chegarem ao workspace. Se a primeira não retornar nenhum 4769, comece pela coleta antes de concluir que não há RC4.

## Os eventos do KDC no log System

O KB5073381 também descreve eventos de auditoria da origem Kdcsvc, no log System, numerados de 201 a 209. Segundo o artigo, eles só são gerados quando o Active Directory não consegue emitir tickets de serviço ou chaves de sessão com AES-SHA1. Alguns exemplos do texto: o 201 aparece quando o cliente anuncia apenas RC4 e o serviço não tem `msds-SupportedEncryptionTypes` definido; o 202 quando o serviço não tem chaves AES; o 205 quando o controlador de domínio tem um `DefaultDomainSupportedEncTypes` explícito que permite RC4. O próprio artigo avisa que a ausência desses eventos não garante que dispositivos que não são Windows vão continuar autenticando.

Os dois lados se completam. O 4769 mostra o RC4 que foi de fato emitido; os eventos 201 a 209 mostram onde o KDC esbarrou em falta de AES.

## Como remover o RC4 que sobrou

A página de remediação da Microsoft dá os caminhos:

- Conta antiga sem chaves AES: trocar a senha gera as chaves.
- Conta com `msDS-SupportedEncryptionTypes` incluindo RC4: ajustar o atributo para AES, por exemplo 24 (0x18), que corresponde a AES 128 e AES 256.
- Máquina que não anuncia AES: ajustar a política "Network security: Configure encryption types allowed for Kerberos" e reiniciar, para que ela atualize o próprio atributo no AD.
- Dispositivo de terceiros que só fala RC4: falar com o fabricante. O KB5073381 recomenda, quando o RC4 ainda for necessário, habilitá-lo explicitamente apenas nos serviços que precisam, no `msds-SupportedEncryptionTypes`, em vez de reabrir o padrão do domínio inteiro.

Para cada serviço que continuar aceitando RC4 por necessidade, aplique o que o ATT&CK pede em M1027: senha longa e, quando possível, conta de serviço gerenciada por grupo.

<!-- Alessandro: se você tem sistemas que ainda dependem de RC4, descreva como decidiu entre exceção por conta e migração. -->

## Referências

- [KB5073381: How to manage Kerberos KDC usage of RC4 for service account ticket issuance changes related to CVE-2026-20833](<https://support.microsoft.com/help/5073381>)
- [Detect and remediate RC4 usage in Kerberos, Microsoft Learn](<https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos>)
- [4769(S, F): A Kerberos service ticket was requested, Microsoft Learn](<https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769>)
- [SecurityEvent, referência da tabela no Azure Monitor](<https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityevent>)
- [MITRE ATT&CK, Steal or Forge Kerberos Tickets: Kerberoasting (T1558.003)](<https://attack.mitre.org/techniques/T1558/003/>)
