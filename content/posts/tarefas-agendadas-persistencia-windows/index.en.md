---
title: "What to look for when an attacker uses scheduled tasks on Windows"
date: 2026-12-03
draft: false
description: "Why scheduled tasks are a common persistence method on Windows, how to hunt for their creation with KQL in Defender for Endpoint and how to find tasks hidden by removing the SD value from the registry."
summary: "Scheduled tasks give persistence and execution as SYSTEM. A KQL query to find who creates tasks with schtasks and a way to find tasks hidden in the registry."
categories: ["Detection"]
tags: ["kql", "defender for endpoint", "endpoint", "persistence", "windows"]
nivel: "intermediario"
series: ["KQL detections"]
mitre:
  - { tatica: "TA0003", tecnica: "T1053.005", nome: "Scheduled Task" }
---

After getting into a Windows machine, an attacker wants two things: to run code again after a reboot and, if possible, with more privilege than they had. Task Scheduler delivers both. MITRE ATT&CK catalogs this abuse as [Scheduled Task/Job: Scheduled Task (T1053.005)](https://attack.mitre.org/techniques/T1053/005/) and places it under three tactics at once: Execution, Persistence and Privilege Escalation. The page mentions running a process under the context of a specified account, such as SYSTEM.

The command for this ships with the system. The [schtasks create](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create) reference shows the basic syntax with `/sc` (schedule type), `/tn` (task name), `/tr` (program to run) and `/ru` (account that runs the task). The `System` value for `/ru` means the local System account, which the documentation itself describes as a highly privileged account used by the operating system and system services. Schedule types include `ONSTART` and `ONLOGON`, which fire the task at startup and at logon.

The example MITRE attributes to the APT3 group shows what this looks like in practice:

```powershell
schtasks /create /tn "mysc" /tr C:\Users\Public\test.exe /sc ONLOGON /ru "System"
```

An executable in `C:\Users\Public`, triggered at every logon, running as SYSTEM. That is the pattern worth hunting for.

## The query in Defender for Endpoint

The advanced hunting [DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) table records process creation, with the command line and the process that started each one. That is enough to see every `schtasks.exe` call that creates a task.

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

What each part does:

- `FileName` holds the file name of the created process. `ProcessVersionInfoOriginalFileName` holds the original name stored in the executable's version information, which helps catch a renamed copy of `schtasks.exe`. The table documentation warns that these version columns are metadata and don't say whether the file is signed; the `DeviceFileCertificateInfo` table covers that.
- `contains "/create"` keeps only calls that create tasks. Queries, deletions and manual runs are left out.
- `RunsAsSystem` flags rows where `/ru` points to the System account. The [Schtasks.exe documentation](https://learn.microsoft.com/en-us/windows/win32/taskschd/schtasks) accepts `""`, `NT AUTHORITY\SYSTEM` or `SYSTEM` for the system account. The regular expression covers the last two forms; the empty value is left for the next tuning round.
- `InitiatingProcessFileName` and `InitiatingProcessCommandLine` show who called `schtasks.exe`. In practice, this is the column that separates noise from what matters.

Result volume depends heavily on the environment, because installers and management tools create tasks all the time. A triage suggestion of mine, not an official rule: look first at rows where `RunsAsSystem` is true, then at tasks whose `/tr` points to user-writable folders (`C:\Users\Public`, `AppData`, `Temp`) and at those created from processes that normally don't schedule anything, such as Office applications or script interpreters.

<!-- Alessandro: query not run in a real environment. Validate the results in an environment with Defender for Endpoint and note which legitimate tools show up often, to build an exclusion list. -->

<!-- Alessandro: add your experience with scheduled tasks found in environments you manage here, without naming companies. -->

The query has a clear limit: it only sees `schtasks.exe`. Tasks created through PowerShell cmdlets or directly through the Task Scheduler API don't go through this executable. The [DeviceEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table) table receives other kinds of device activity, and the list of `ActionType` values for each table is in the schema reference inside the Defender portal. It is worth opening that reference in your tenant to see which scheduled task events are available to extend the hunt.

## Tasks that disappear from Task Scheduler

MITRE describes a variation that is harder to catch: "hidden" tasks that don't show up for defender tools or manual queries. According to the technique page, the attacker hides the task from `schtasks /query` and Task Scheduler by deleting the associated security descriptor (SD) registry value, and this deletion must be done with SYSTEM permissions.

Microsoft documented the case in detail in its analysis of the [Tarrask malware](https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/), used by the group the company now calls Silk Typhoon (formerly HAFNIUM). Each task has a key under:

```text
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<task name>
```

The group deleted the `SD` value from that key. The task kept running but no longer showed up in `schtasks /query` or in Task Scheduler. The article also notes that a `reg delete` from a regular elevated prompt gets "Access Denied", because the deletion has to happen in the context of the SYSTEM user.

Microsoft's recommendation in the same article is to walk the `TaskCache\Tree` hive looking for tasks without the SD value. A PowerShell starting point, to be run as administrator:

```powershell
Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse |
    Where-Object { $null -eq $_.GetValue('SD') } |
    Select-Object -ExpandProperty Name
```

Check each returned key before drawing conclusions: the script lists what has no SD, and the analyst decides whether it is a hidden task.

<!-- Alessandro: script not run in a real environment. Run it on a lab machine, check that reading works with an administrator account and see whether Task Scheduler folders show up in the output. -->

## The logs that need to be turned on

The same Tarrask article points to two sources in Windows itself: event 4698 in the Security log and the `Microsoft-Windows-TaskScheduler/Operational` log. It also warns that neither is audited by default; the administrator has to turn them on.

Event 4698 ("A scheduled task was created") belongs to the [Audit Other Object Access Events](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-other-object-access-events) subcategory, together with 4699 (deleted), 4700 (enabled), 4701 (disabled) and 4702 (updated). Microsoft rates the volume of this subcategory as low and recommends auditing success precisely because of the scheduled task events. With auditing on and security events sent to Microsoft Sentinel, task creation gets recorded even when `schtasks.exe` isn't involved.

For teams that already have Defender for Endpoint, the query above covers the most common case in a few minutes. Windows auditing and the registry sweep cover what it can't see.

## References

- MITRE ATT&CK. [Scheduled Task/Job: Scheduled Task (T1053.005)](https://attack.mitre.org/techniques/T1053/005/)
- Microsoft Learn. [schtasks create](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create)
- Microsoft Learn. [Schtasks.exe](https://learn.microsoft.com/en-us/windows/win32/taskschd/schtasks)
- Microsoft Learn. [DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- Microsoft Learn. [DeviceEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table)
- Microsoft Learn. [Audit Other Object Access Events](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-other-object-access-events)
- Microsoft Security Blog. [Tarrask malware uses scheduled tasks for defense evasion](https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/)
