# Suspicious registry persistence

## Description

Detects suspicious registry persistence that may be indicator of malicious activities.
Can be used as a hunting query as well.

## KQL query

```KQL
SecurityEvent
| where EventID == 4688
| extend Image = tolower(tostring(NewProcessName)),
         Cmd = tolower(tostring(CommandLine))
| where
    Cmd contains "\\software\\microsoft\\windows\\currentversion\\run"
    or Cmd contains "\\software\\wow6432node\\microsoft\\windows\\currentversion\\run"
| project
    TimeGenerated,
    Computer,
    Account,
    NewProcessName,
    ParentProcessName,
    CommandLine
| order by TimeGenerated desc
```
