# Suspicious Service Installation - DeviceEvents

## Description

The analytics rule looks for suspicious services in DeviceEvents table.
As mentioned in the logic below, the installed service is considered suspicious if it meets one or more of the following:<br>
- Not present in the Common Service Names list (see commonServiceNames list);
- Installed by an installer not commonly used or used for malicious purposes (see SuspiciousInstallers list);
- Suspicious interpreter is used (see SuspiciousInterpreters list);
- Installed in an unexpected folder or folder not commonly used for service installations (see SuspiciousServiceImages list);
- A suspicious command line is used for the installation (see SuspiciousCommandLine list);
The detection can be modified by including or excluding one or more of the aforementioned lists.
Microsoft Corporation has been excluded from the company names in order to reduce false positives.


## KQL query

```KQL
let commonServiceNames = (DeviceEvents
| where Timestamp >= ago(30d)
| where ActionType == "ServiceInstalled"
| extend AdditionalFields = parse_json(AdditionalFields)
| extend
    ServiceName = tostring(AdditionalFields.ServiceName),
    ServiceAccount = tostring(AdditionalFields.ServiceAccount),
    ServiceStartType = tostring(AdditionalFields.ServiceStartType),
    ServiceType = tostring(AdditionalFields.ServiceType)
| summarize count() by ServiceName
| sort by count_ desc
| top 1000  by count_
| where count_ >= 1000);
let SuspiciousInstallers = dynamic([
    "sc.exe",
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wmic.exe",
    "psexec.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe"
]);
let SuspiciousServiceImages = dynamic([
    @"\ProgramData\",
    @"\Users\",
    @"\AppData\",
    @"\Temp\",
    @"\Windows\Temp\",
    @"\Downloads\",
    @"\Recycle.Bin\"
]);
let SuspiciousInterpreters = dynamic([
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe"
]);
let SuspiciousCommandLine = dynamic([
    "-enc",
    "encodedcommand",
    "downloadstring",
    "invoke-expression",
    "iex(",
    "frombase64string",
    "http://",
    "https://"
]);
DeviceEvents
| where TimeGenerated > ago(7d)
| where ActionType == "ServiceInstalled"
| extend AdditionalFields = parse_json(AdditionalFields)
| extend
    ServiceName = tostring(AdditionalFields.ServiceName),
    ServiceAccount = tostring(AdditionalFields.ServiceAccount),
    ServiceStartType = tostring(AdditionalFields.ServiceStartType),
    ServiceType = tostring(AdditionalFields.ServiceType)
| where ServiceName !in (commonServiceNames)
//| where InitiatingProcessFileName has_any (SuspiciousInstallers)
//| where ProcessCommandLine has_any (SuspiciousCommandLine)
//| where FolderPath has_any (SuspiciousServiceImages)
| where FileName has_any (SuspiciousInterpreters)
| where InitiatingProcessVersionInfoCompanyName != @"Microsoft Corporation"
```
