---
title: "O que procurar quando um atacante usa tarefas agendadas no Windows"
date: 2026-12-03
draft: false
description: "Por que tarefas agendadas são uma forma comum de persistência no Windows, como procurar a criação delas com KQL no Defender for Endpoint e como encontrar tarefas escondidas pela remoção do valor SD no registro."
summary: "Tarefas agendadas dão persistência e execução como SYSTEM. Uma consulta KQL para achar quem cria tarefas com o schtasks e um roteiro para encontrar tarefas escondidas no registro."
categories: ["Detecção"]
tags: ["kql", "defender for endpoint", "endpoint", "persistência", "windows"]
nivel: "intermediario"
series: ["Detecções com KQL"]
mitre:
  - { tatica: "TA0003", tecnica: "T1053.005", nome: "Scheduled Task" }
---

Depois de entrar em uma máquina Windows, o atacante quer duas coisas: voltar a executar código depois de uma reinicialização e, se possível, com mais privilégio do que tinha. O Agendador de Tarefas entrega as duas. O MITRE ATT&CK cataloga o abuso como [Scheduled Task/Job: Scheduled Task (T1053.005)](https://attack.mitre.org/techniques/T1053/005/) e o coloca em três táticas ao mesmo tempo: Execução, Persistência e Escalação de Privilégio. A página cita a possibilidade de executar um processo no contexto de uma conta definida, como SYSTEM.

O comando que faz isso já vem no sistema. A referência do [schtasks create](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create) mostra a sintaxe básica com `/sc` (tipo de agendamento), `/tn` (nome da tarefa), `/tr` (programa a executar) e `/ru` (conta que executa a tarefa). O valor `System` em `/ru` indica a conta local System, que a própria documentação descreve como uma conta de alto privilégio usada pelo sistema operacional e pelos serviços. Entre os tipos de agendamento estão `ONSTART` e `ONLOGON`, que disparam a tarefa na inicialização e no logon.

O exemplo que o MITRE atribui ao grupo APT3 mostra como isso fica na prática:

```powershell
schtasks /create /tn "mysc" /tr C:\Users\Public\test.exe /sc ONLOGON /ru "System"
```

Um executável em `C:\Users\Public`, disparado a cada logon, rodando como SYSTEM. Esse é o padrão que vale procurar.

## A consulta no Defender for Endpoint

A tabela [DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) do advanced hunting registra a criação de processos, com a linha de comando e o processo que iniciou cada um. É o suficiente para ver toda chamada ao `schtasks.exe` que cria uma tarefa.

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "schtasks.exe" or ProcessVersionInfoOriginalFileName =~ "schtasks.exe"
| where ProcessCommandLine contains "/create"
| extend RunsAsSystem = ProcessCommandLine matches regex @'(?i)/ru\s+"?(nt authority\\)?system'
| project Timestamp, DeviceName, AccountName, RunsAsSystem, ProcessCommandLine,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

O que cada parte faz:

- `FileName` traz o nome do arquivo do processo criado. `ProcessVersionInfoOriginalFileName` traz o nome original gravado nas informações de versão do executável, o que ajuda a pegar uma cópia do `schtasks.exe` renomeada. A documentação da tabela avisa que essas colunas de versão são metadados e não dizem se o arquivo é assinado; para isso existe a tabela `DeviceFileCertificateInfo`.
- `contains "/create"` filtra só as chamadas que criam tarefas. Consultas, exclusões e execuções manuais ficam de fora.
- `RunsAsSystem` marca as linhas em que `/ru` aponta para a conta System. A [documentação do Schtasks.exe](https://learn.microsoft.com/en-us/windows/win32/taskschd/schtasks) aceita `""`, `NT AUTHORITY\SYSTEM` ou `SYSTEM` para a conta de sistema. A expressão regular cobre as duas últimas formas; o valor vazio fica para a próxima rodada de ajuste.
- `InitiatingProcessFileName` e `InitiatingProcessCommandLine` mostram quem chamou o `schtasks.exe`. Na prática, é essa coluna que separa o ruído do que interessa.

O volume de resultados depende muito do ambiente, porque instaladores e ferramentas de gestão criam tarefas o tempo todo. Uma sugestão minha para a triagem, e não uma regra oficial: olhe primeiro as linhas com `RunsAsSystem` verdadeiro, depois as tarefas cujo `/tr` aponta para pastas graváveis pelo usuário (`C:\Users\Public`, `AppData`, `Temp`) e as criadas a partir de processos que normalmente não agendam nada, como aplicativos do Office ou interpretadores de script.

<!-- Alessandro: consulta não executada em ambiente real. Valide os resultados em um ambiente com Defender for Endpoint e anote quais ferramentas legítimas aparecem com frequência, para montar uma lista de exceções. -->

<!-- Alessandro: acrescente aqui sua experiência com tarefas agendadas encontradas em ambientes que você administra, sem citar nomes de empresas. -->

A consulta tem um limite claro: ela só enxerga o `schtasks.exe`. Tarefas criadas pelos cmdlets do PowerShell ou diretamente pela API do Agendador não passam por esse executável. A tabela [DeviceEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table) recebe outros tipos de atividade do dispositivo, e a lista de valores de `ActionType` de cada tabela fica na referência de esquema dentro do portal do Defender. Vale abrir essa referência no seu locatário e ver quais eventos de tarefa agendada estão disponíveis para complementar a busca.

## Tarefas que somem do Agendador

O MITRE descreve uma variação mais difícil de pegar: tarefas "ocultas", que não aparecem para as ferramentas de defesa nem nas consultas manuais. Segundo a página da técnica, o atacante esconde a tarefa do `schtasks /query` e do Agendador de Tarefas apagando o valor de registro do descritor de segurança (SD) associado a ela, e essa exclusão precisa ser feita com permissões de SYSTEM.

A Microsoft documentou o caso em detalhe na análise do [malware Tarrask](https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/), usado pelo grupo que hoje a empresa chama de Silk Typhoon (antes HAFNIUM). Cada tarefa tem uma chave em:

```text
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<nome da tarefa>
```

O grupo apagou o valor `SD` dessa chave. A tarefa continuou rodando, mas deixou de aparecer no `schtasks /query` e no Agendador. O texto também registra que um `reg delete` feito de um prompt elevado comum recebe "Access Denied", porque a exclusão precisa acontecer no contexto do usuário SYSTEM.

A recomendação da Microsoft no mesmo artigo é percorrer a árvore `TaskCache\Tree` procurando tarefas sem o valor SD. Um ponto de partida em PowerShell, a ser executado como administrador:

```powershell
Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse |
    Where-Object { $null -eq $_.GetValue('SD') } |
    Select-Object -ExpandProperty Name
```

Confira cada chave retornada antes de concluir alguma coisa: o script lista o que não tem SD, e é o analista quem decide se aquilo é uma tarefa escondida.

<!-- Alessandro: script não executado em ambiente real. Rode em uma máquina de laboratório, confira se a leitura funciona com uma conta de administrador e veja se pastas do Agendador aparecem no resultado. -->

## Os logs que precisam estar ligados

O mesmo artigo sobre o Tarrask aponta duas fontes no próprio Windows: o evento 4698 no log de Segurança e o log `Microsoft-Windows-TaskScheduler/Operational`. E avisa que nenhuma das duas é auditada por padrão; o administrador precisa ligar.

O evento 4698 ("A scheduled task was created") pertence à subcategoria [Audit Other Object Access Events](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-other-object-access-events), junto com 4699 (exclusão), 4700 (habilitação), 4701 (desabilitação) e 4702 (atualização). A Microsoft classifica o volume dessa subcategoria como baixo e recomenda auditar os sucessos justamente por causa dos eventos de tarefa agendada. Com a auditoria ligada e os eventos de segurança enviados ao Microsoft Sentinel, a criação de tarefas passa a ser registrada mesmo quando não há `schtasks.exe` envolvido.

Para quem já tem Defender for Endpoint, a consulta acima resolve o caso mais comum em poucos minutos. A auditoria do Windows e a varredura do registro cobrem o que ela não enxerga.

## Referências

- MITRE ATT&CK. [Scheduled Task/Job: Scheduled Task (T1053.005)](https://attack.mitre.org/techniques/T1053/005/)
- Microsoft Learn. [schtasks create](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create)
- Microsoft Learn. [Schtasks.exe](https://learn.microsoft.com/en-us/windows/win32/taskschd/schtasks)
- Microsoft Learn. [DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- Microsoft Learn. [DeviceEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table)
- Microsoft Learn. [Audit Other Object Access Events](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-other-object-access-events)
- Microsoft Security Blog. [Tarrask malware uses scheduled tasks for defense evasion](https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/)
