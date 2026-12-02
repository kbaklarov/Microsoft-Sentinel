# Risk-Scored Suspicious Service Installations - DeviceEvents

## Description

The analytics rule is similar to the rule "Suspicious Service Installations - DeviceEvents", but here a risk score is added for each malicious indicator.


## KQL query

```KQL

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
| where ActionType == "ServiceInstalled"
| extend AdditionalFields = parse_json(AdditionalFields)
| extend
    ServiceName = tostring(AdditionalFields.ServiceName),
    ServiceAccount = tostring(AdditionalFields.ServiceAccount),
    ServiceStartType = tostring(AdditionalFields.ServiceStartType),
    ServiceType = tostring(AdditionalFields.ServiceType)
| extend DetectionScore = 0
// Service installed by suspicious tooling
| extend DetectionScore =
    DetectionScore +
    iff(InitiatingProcessFileName has_any (SuspiciousInstallers), 25, 0)
// Service executable running from user-writable locations
| extend DetectionScore =
    DetectionScore +
    iff(FolderPath has_any (SuspiciousServiceImages), 30, 0)
// Service executing scripting/interpreter binaries
| extend DetectionScore =
    DetectionScore +
    iff(FileName has_any (SuspiciousInterpreters), 30, 0)
// Suspicious command line patterns
| extend DetectionScore =
    DetectionScore +
    iff(
        ProcessCommandLine has_any (SuspiciousCommandLine),
        30,
        0
    )
// Service running as SYSTEM is higher impact
| extend DetectionScore =
    DetectionScore +
    iff(ServiceAccount =~ "LocalSystem", 10, 0)
| where not(
    InitiatingProcessFileName =~ "msiexec.exe"
    and InitiatingProcessVersionInfoCompanyName =~ "Microsoft Corporation")
```
