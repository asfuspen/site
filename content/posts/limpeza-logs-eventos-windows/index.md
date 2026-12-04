---
title: "Limpar o log de eventos também deixa rastro no Windows"
date: 2026-12-04
draft: false
description: "Como atacantes apagam os logs de eventos do Windows, o que o evento 1102 registra quando o log de Segurança é limpo e duas consultas KQL, uma no Microsoft Sentinel e outra no Defender for Endpoint, para encontrar a limpeza."
summary: "Apagar o log de Segurança gera o evento 1102, e os comandos de limpeza aparecem na telemetria de processos. Duas consultas KQL para pegar as duas pontas."
categories: ["Detecção"]
tags: ["kql", "microsoft sentinel", "defender for endpoint", "windows", "logs"]
nivel: "intermediario"
series: ["Detecções com KQL"]
mitre:
  - { tatica: "TA0112", tecnica: "T1685.005", nome: "Clear Windows Event Logs" }
---

Quem investiga um incidente no Windows depende dos logs de eventos para montar a linha do tempo. O atacante sabe disso, e apagar esses logs antes de sair é uma forma barata de atrapalhar a investigação. O MITRE ATT&CK cataloga o comportamento como [Clear Windows Event Logs (T1685.005)](https://attack.mitre.org/techniques/T1685/005/), sub-técnica de Disable or Modify Tools, dentro da tática Defense Impairment (TA0112) criada na reorganização da matriz em 2026.

A página da técnica lista três formas de limpar os logs. A primeira usa o utilitário nativo, com privilégio de administrador:

```powershell
wevtutil cl system
wevtutil cl application
wevtutil cl security
```

A segunda passa pelo Visualizador de Eventos ou pelo PowerShell. O exemplo do MITRE é `Remove-EventLog -LogName Security`, que, segundo a página, apaga o log de Segurança e desativa o registro de eventos futuros depois da reinicialização. A terceira é apagar direto os arquivos guardados em `C:\Windows\System32\winevt\logs\`.

A boa notícia é que a limpeza em si costuma deixar marca. Este post trata de duas: o evento que o próprio Windows grava e o processo que executou o comando.

## O evento 1102

Quando o log de Segurança é apagado, o Windows grava o evento [1102, "The audit log was cleared"](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102). A documentação diz que ele é gerado toda vez que o log de auditoria de Segurança é limpo. O evento fica no canal `Security`, vem do provedor `Microsoft-Windows-Eventlog` e traz no bloco Subject a conta que fez a limpeza: `SubjectUserSid`, `SubjectUserName`, `SubjectDomainName` e `SubjectLogonId`.

A recomendação da Microsoft na mesma página é direta: normalmente esse evento não deveria aparecer, quase nunca há motivo para limpar o log de Segurança à mão, e cada ocorrência merece investigação.

Repare no limite: o 1102 cobre o log de Segurança. Um `wevtutil cl system` ou `wevtutil cl application` não está descrito nessa página. Para esses casos, a segunda consulta deste post procura o comando que fez a limpeza.

### Consulta no Microsoft Sentinel

Com os eventos de segurança do Windows chegando ao workspace, eles ficam na tabela [SecurityEvent](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent). A consulta abaixo lista as limpezas dos últimos 30 dias com a conta responsável:

```kql
SecurityEvent
| where TimeGenerated > ago(30d)
| where EventID == 1102
| project TimeGenerated, Computer, SubjectUserName, SubjectDomainName,
    SubjectLogonId, SubjectUserSid, EventSourceName, Activity
| order by TimeGenerated desc
```

`Computer` e `SubjectUserName` respondem às duas primeiras perguntas da investigação: em qual máquina e com qual conta. O `SubjectLogonId` identifica a sessão de logon, o que permite procurar outros eventos gerados pela mesma sessão antes da limpeza. Um ponto prático: o que já foi enviado ao workspace antes do `wevtutil` continua lá, porque o comando atua no log local da máquina. Esse é um bom argumento para coletar os eventos de segurança dos servidores críticos.

A Microsoft publica uma consulta de exemplo parecida para a tabela [WindowsEvent](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/queries/windowsevent), que procura os eventos 1102 e 4719 (mudança na política de auditoria). Se o seu ambiente coleta pela tabela WindowsEvent em vez da SecurityEvent, comece por ela.

<!-- Alessandro: consulta não executada em ambiente real. Confira se os campos Subject vêm preenchidos para o evento 1102 na tabela SecurityEvent do seu workspace. -->

## A consulta no Defender for Endpoint

A tabela [DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) registra a criação de processos com a linha de comando e o processo pai. Ela permite pegar a limpeza de qualquer log, inclusive System e Application, pelo comando usado:

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ((FileName =~ "wevtutil.exe" or ProcessVersionInfoOriginalFileName =~ "wevtutil.exe")
        and ProcessCommandLine matches regex @"(?i)\s(cl|clear-log)\s")
    or (FileName in~ ("powershell.exe", "pwsh.exe")
        and ProcessCommandLine has_any ("Clear-EventLog", "Remove-EventLog"))
| project Timestamp, DeviceName, AccountName, AccountDomain, FileName,
    ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

O primeiro bloco pega o `wevtutil` com o subcomando de limpeza. A [referência do wevtutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) define a sintaxe como `{cl | clear-log} <Logname> [/bu:<Backup>]`, por isso a expressão regular aceita as duas formas. A coluna `ProcessVersionInfoOriginalFileName` ajuda a pegar uma cópia renomeada do executável.

O segundo bloco pega os cmdlets do PowerShell. O [Clear-EventLog](https://learn.microsoft.com/en-us/powershell/module/Microsoft.PowerShell.Management/clear-eventlog?view=powershell-5.1) apaga todas as entradas dos logs indicados, na máquina local ou em computadores remotos, e exige que o usuário seja membro do grupo Administradores. A documentação avisa que os cmdlets com o substantivo `EventLog` funcionam só com os logs clássicos. O `Remove-EventLog` é o exemplo citado pelo MITRE.

Para a triagem, uma sugestão minha e não uma regra oficial: a opção `/bu` do `wevtutil` salva os eventos apagados em um arquivo `.evtx` antes da limpeza. Uma limpeza com backup tem mais cara de manutenção; uma limpeza sem backup, feita a partir de um interpretador de script ou de um processo que não costuma administrar a máquina, merece prioridade. A coluna `InitiatingProcessFileName` é o que separa um caso do outro.

<!-- Alessandro: consulta não executada em ambiente real. Rode no Defender e anote quais ferramentas legítimas limpam logs no seu ambiente, para montar a lista de exceções. -->

<!-- Alessandro: acrescente aqui sua experiência, por exemplo se já encontrou limpeza de logs em ambientes que você administra, sem citar nomes de empresas. -->

## O que a consulta não vê

A busca por linha de comando tem pontos cegos conhecidos. Um comando do PowerShell passado de forma codificada não mostra `Clear-EventLog` em texto claro. A limpeza feita pela interface do Visualizador de Eventos não passa pelo `wevtutil`. E a exclusão direta dos arquivos em `winevt\logs`, que o MITRE também descreve, precisa de outra abordagem, como a telemetria de arquivos do endpoint. Por isso as duas consultas funcionam melhor juntas: o 1102 cobre o log de Segurança qualquer que seja a ferramenta, e a telemetria de processo cobre os outros logs quando o comando aparece.

## Referências

- MITRE ATT&CK. [Disable or Modify Tools: Clear Windows Event Logs (T1685.005)](https://attack.mitre.org/techniques/T1685/005/)
- Microsoft Learn. [1102(S): The audit log was cleared](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- Microsoft Learn. [wevtutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil)
- Microsoft Learn. [Clear-EventLog](https://learn.microsoft.com/en-us/powershell/module/Microsoft.PowerShell.Management/clear-eventlog?view=powershell-5.1)
- Microsoft Learn. [SecurityEvent](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
- Microsoft Learn. [Queries for the WindowsEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/queries/windowsevent)
- Microsoft Learn. [DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
