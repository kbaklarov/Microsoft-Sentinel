# Potential CreepyDrive Activity - Dropbox OAuth

## Description

The analytics rule looks for potential CreepDrive activity using Dropbox.
Additional fields are added as they can potentially contain URLs.
The results are enriched with mapping the IP from CommonSecurityLog table to the match in Device tables.
Inspired by the Microsoft analytics rule "CreepyDrive request URL sequence".


## KQL query

```KQL
let IP_Host_Map = union isfuzzy=true
(
    DeviceNetworkInfo
    | extend IPAddress = tostring(IPAddresses[0].IPAddress)
    | where isnotempty(IPAddress)
    | project
        IP = IPAddress,
        DeviceId,
        DeviceName,
        TimeGenerated
),
(
    DeviceNetworkEvents
    | where isnotempty(RemoteIP)
    | project
        IP = RemoteIP,
        DeviceId,
        DeviceName,
        TimeGenerated
),
(
    DeviceNetworkEvents
    | where isnotempty(LocalIP)
    | project
        IP = LocalIP,
        DeviceId,
        DeviceName,
        TimeGenerated
)
| where isnotempty(IP)
| summarize
    arg_max(TimeGenerated, DeviceName, DeviceId)
    by IP;

let eventsThreshold = 20;
let DropboxOAuthRegex = @"api.dropboxapi.com/(2|oauth2)/token";
let DropboxContentRegex = @"(api|content).dropboxapi.com/2/files";

let URLs =
    CommonSecurityLog
    | where
        RequestURL matches regex DropboxOAuthRegex
        or RequestURL matches regex DropboxContentRegex
        or Message matches regex DropboxOAuthRegex
        or Message matches regex DropboxContentRegex
        or AdditionalExtensions matches regex DropboxOAuthRegex
        or AdditionalExtensions matches regex DropboxContentRegex
    | project
        TimeGenerated,
        RequestURL,
        RequestMethod,
        SourceIP,
        SourceHostName,
        Message,
        AdditionalExtensions;

CommonSecurityLog
| project
    TimeGenerated,
    RequestURL,
    RequestMethod,
    SourceIP,
    SourceHostName,
    Message,
    AdditionalExtensions
| evaluate sequence_detect(
    TimeGenerated,
    5s,
    8s,
    dbx_login = (
        RequestURL matches regex DropboxOAuthRegex
        or Message matches regex DropboxOAuthRegex
        or AdditionalExtensions matches regex DropboxOAuthRegex
    ),
    dbx_files = (
        RequestURL matches regex DropboxContentRegex
        or Message matches regex DropboxContentRegex
        or AdditionalExtensions matches regex DropboxContentRegex
    ),
    SourceIP,
    SourceHostName
)
| summarize Events = count() by SourceIP, SourceHostName
| where Events >= eventsThreshold
| join kind=inner URLs on SourceIP, SourceHostName
| join kind=leftouter IP_Host_Map on $left.SourceIP == $right.IP
```
