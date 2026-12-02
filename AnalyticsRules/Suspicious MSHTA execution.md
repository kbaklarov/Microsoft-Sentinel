# Suspicious MSHTA execution

## Description

Detects suspicious execution of Microsoft HTML Application Host (MSHTA).
Identifies instances where MSHTA is launched with HTA file references, HTTP/HTTPS URLs, or directly by Windows Explorer.
Can be used as a hunting query as well.


## KQL query

```KQL
SecurityEvent
| where EventID == 4688
| extend Image = tolower(tostring(NewProcessName)),
         ParentImage = tolower(tostring(ParentProcessName)),
         Cmd = tolower(tostring(CommandLine))
| where Image endswith "\\mshta.exe"
| where
    Cmd contains ".hta"
    or Cmd contains "http://"
    or Cmd contains "https://"
    or ParentImage endswith "\\explorer.exe"
| project
    TimeGenerated,
    Computer,
    Account,
    ParentProcessName,
    NewProcessName,
    CommandLine
| order by TimeGenerated desc
```
