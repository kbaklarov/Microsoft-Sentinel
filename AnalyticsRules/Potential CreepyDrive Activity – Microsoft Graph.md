# Potential CreepyDrive Activity – Microsoft Graph

## Description

The analytics rule looks for potential CreepDrive activity using Microsoft OAuth token and Microsoft Graph API.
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
| summarize arg_max(TimeGenerated, DeviceName, DeviceId) by IP;
let eventsThreshold = 20;
let OAuthMSRegex = @"login.(microsoftonline|windows).com/.*/oauth2(/v2.0)?/token";
let GraphDriveRegex = @"graph.microsoft.(com|us)/(v1.0|beta)/.*drive";
let URLs =
CommonSecurityLog
| where
    RequestURL matches regex OAuthMSRegex
    or RequestURL matches regex GraphDriveRegex
    or Message matches regex OAuthMSRegex
    or Message matches regex GraphDriveRegex
    or AdditionalExtensions matches regex OAuthMSRegex
    or AdditionalExtensions matches regex GraphDriveRegex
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
    ms_login = (
        RequestURL matches regex OAuthMSRegex
        or Message matches regex OAuthMSRegex
        or AdditionalExtensions matches regex OAuthMSRegex
    ),
    ms_graph = (
        RequestURL matches regex GraphDriveRegex
        or Message matches regex GraphDriveRegex
        or AdditionalExtensions matches regex GraphDriveRegex
    ),
    SourceIP,
    SourceHostName
)
| summarize Events = count() by SourceIP, SourceHostName
| where Events >= eventsThreshold
| join kind=inner URLs on SourceIP, SourceHostName
| join kind=leftouter IP_Host_Map on $left.SourceIP == $right.IP
```
