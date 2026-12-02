---
title: "Who still gets RC4 Kerberos tickets in your domain"
date: 2026-12-02
draft: false
description: "After the change tied to CVE-2026-20833, domain controllers stopped assuming RC4 for accounts with no encryption type defined. How to find the RC4 that is left with event 4769 and KQL in Microsoft Sentinel, and why that is also Kerberoasting hunting."
summary: "RC4 is no longer the Kerberos default in Active Directory. How to find who still gets tickets with it and tell legacy dependencies apart from Kerberoasting."
categories: ["Detection"]
tags: ["kql", "sentinel", "active directory", "kerberos", "rc4", "kerberoasting"]
series: ["KQL detections"]
nivel: "intermediario"
mitre:
  - { tatica: "TA0006", tecnica: "T1558.003", nome: "Kerberoasting" }
---

In January 2026 Microsoft published [KB5073381](<https://support.microsoft.com/help/5073381>), about KDC use of RC4 when issuing tickets for service accounts, tied to CVE-2026-20833. The article describes three phases. The January 13, 2026 updates added audit events and the `RC4DefaultDisablementPhase` registry value. The April 14, 2026 updates changed the default `DefaultDomainSupportedEncTypes` value used by the KDC to "AES-SHA1 only: 0x18" for accounts without `msds-SupportedEncryptionTypes` defined, still with manual rollback. And, according to the text, updates released in or after July 2026 remove support for `RC4DefaultDisablementPhase` and turn on the enforcement phase.

In December, with domain controllers updated, the RC4 that still shows up in service tickets comes from explicit configuration: an account with RC4 in `msDS-SupportedEncryptionTypes`, or a `DefaultDomainSupportedEncTypes` that includes RC4. Sometimes someone reopened the door for a legacy system. Sometimes it is exactly what an attacker is looking for. This article shows how to see both cases with event 4769 in Microsoft Sentinel.

## Why attackers care about RC4

The [Kerberoasting (T1558.003)](<https://attack.mitre.org/techniques/T1558/003/>) technique, under the Credential Access tactic, starts from a simple premise: any account with a valid TGT can ask the domain controller for a service ticket for any SPN. MITRE ATT&CK explains that portions of these tickets may be encrypted with RC4 and that the hash of the service account tied to the SPN is used as the key, which leaves the ticket open to offline brute force. If the service account password falls, the attacker gains a valid account for persistence, privilege escalation and lateral movement.

The first mitigation ATT&CK lists (M1041) is to enable AES Kerberos encryption instead of RC4 where possible. The other two are long passwords for service accounts, ideally 25 characters or more, or Group Managed Service Accounts (M1027), and least privilege for those accounts (M1026).

The detection strategy listed on the same page, DET0157, watches service ticket requests in event 4769 that use RC4 (etype 0x17) and accounts requesting an unusual number of tickets. That is the starting point for the queries below.

## What event 4769 shows

Event [4769, "A Kerberos service ticket was requested"](<https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769>), is logged on the domain controller for every service ticket request. The fields that matter here:

| Event field | XML name | Meaning |
|---|---|---|
| Account Name | `TargetUserName` | Account that requested the ticket. Computer accounts end with `$` |
| Service Name | `ServiceName` | Account or computer the ticket was requested for |
| Client Address | `IpAddress` | IP the request came from |
| Ticket Encryption Type | `TicketEncryptionType` | Cryptographic suite used for the issued ticket |
| Failure Code | `Status` | Result of the request, `0x0` when the ticket was issued |

In the type table on the same page, `0x17` is RC4-HMAC, while `0x11` and `0x12` are AES128 and AES256. Microsoft's page on [detecting and remediating RC4 usage in Kerberos](<https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos>) carries a useful warning: in the `msDS-SupportedEncryptionTypes` attribute, the same number 0x17 means something else (a combination of DES, RC4 and AES 256). Do not mix the two tables when reading results.

In the Sentinel [SecurityEvent](<https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityevent>) table, `TicketEncryptionType` is not a column. The value sits inside the `EventData` column as XML and has to be extracted in the query.

## Inventory: which services still get RC4

The first query lists, per service, the tickets issued with RC4 in the last seven days, with the accounts and IPs that requested them.

```kql
// Alessandro: query not yet run in a real environment, validate before publishing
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

Each row is a service account that accepts RC4. For each one, check `msDS-SupportedEncryptionTypes`. The remediation page shows how to read the attribute in the Attribute Editor of Active Directory Users and Computers, with Advanced Features enabled, or with `Get-ADObject` requesting the `msDS-SupportedEncryptionTypes` property. It also points to two scripts in the microsoft/Kerberos-Crypto repository on GitHub, `Get-KerbEncryptionUsage.ps1` (which accepts `-Encryption RC4`) and `List-AccountKeys.ps1`, that build this survey from the event log.

<!-- Alessandro: if you have run this inventory, say how many services showed up and what kind they were (legacy application, appliance, old service account), without data that identifies the environment. -->

## Hunting: one account requesting RC4 for many services

A legacy application usually requests tickets for the same few services. A Kerberoasting tool does the opposite: the same account, from the same IP, requests tickets for many SPNs in a short time. The second query looks for that pattern.

```kql
// Alessandro: query not yet run in a real environment, validate before publishing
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

Two choices here are mine, not official values. The limit of five distinct services per hour is a starting point to tune after looking at the environment's history. Excluding services ending in `$` (computer accounts) and `krbtgt` assumes the typical Kerberoasting target is a user account used as a service account; if the inventory above shows something different in your domain, drop the filter.

<!-- Alessandro: state here which threshold worked best in your environment after validating the query. -->

Both queries depend on 4769 events from the domain controllers reaching the workspace. If the first one returns no 4769 at all, start with collection before concluding there is no RC4.

## KDC events in the System log

KB5073381 also describes audit events from the Kdcsvc source, in the System log, numbered 201 to 209. According to the article, they are only generated when Active Directory cannot issue AES-SHA1 service tickets or session keys. Some examples from the text: 201 appears when the client advertises only RC4 and the service has no `msds-SupportedEncryptionTypes` defined; 202 when the service has no AES keys; 205 when the domain controller has an explicit `DefaultDomainSupportedEncTypes` that allows RC4. The article itself warns that the absence of these events does not guarantee that non-Windows devices will keep authenticating.

The two sides complement each other. Event 4769 shows the RC4 that was actually issued; events 201 to 209 show where the KDC ran into missing AES.

## Removing the RC4 that is left

Microsoft's remediation page gives the paths:

- Old account without AES keys: changing the password generates the keys.
- Account with `msDS-SupportedEncryptionTypes` including RC4: set the attribute to AES, for example 24 (0x18), which means AES 128 and AES 256.
- Machine that does not advertise AES: adjust the "Network security: Configure encryption types allowed for Kerberos" policy and restart, so it updates its own attribute in AD.
- Third-party device that only speaks RC4: talk to the vendor. When RC4 is still needed, KB5073381 recommends enabling it explicitly only on the services that need it, in `msds-SupportedEncryptionTypes`, instead of reopening the default for the whole domain.

For every service that keeps accepting RC4 out of necessity, apply what ATT&CK asks for in M1027: a long password and, where possible, a group managed service account.

<!-- Alessandro: if you have systems that still depend on RC4, describe how you chose between a per-account exception and migration. -->

## References

- [KB5073381: How to manage Kerberos KDC usage of RC4 for service account ticket issuance changes related to CVE-2026-20833](<https://support.microsoft.com/help/5073381>)
- [Detect and remediate RC4 usage in Kerberos, Microsoft Learn](<https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos>)
- [4769(S, F): A Kerberos service ticket was requested, Microsoft Learn](<https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769>)
- [SecurityEvent table reference, Azure Monitor](<https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityevent>)
- [MITRE ATT&CK, Steal or Forge Kerberos Tickets: Kerberoasting (T1558.003)](<https://attack.mitre.org/techniques/T1558/003/>)
