# Potential Remcos RAT Execution

## Description



## KQL query

```KQL
SecurityEvent
| where EventID == 4688
| extend Image = tolower(tostring(NewProcessName)),
         ParentImage = tolower(tostring(ParentProcessName)),
         Cmd = tolower(tostring(CommandLine))
| where Image endswith "\\powershell.exe"
    or Image endswith "\\pwsh.exe"
| where isnotempty(Cmd)
//
// Attack chain indicators
//
| extend
    IsMshtaParent =
        ParentImage endswith "\\mshta.exe",
    HasDefenderExclusion =
        Cmd contains "add-mppreference"
        and (Cmd contains "exclusionpath"
             or Cmd contains "exclusionprocess"
             or Cmd contains "exclusionextension"),
    HasHiddenBypass =
        Cmd contains "bypass"
        and (Cmd contains "windowstyle hidden"
             or Cmd contains "-w hidden"
             or Cmd contains "-windowstyle 1"),
    HasDownload =
        Cmd contains "downloadstring"
        or Cmd contains "downloadfile"
        or Cmd contains "invoke-webrequest"
        or Cmd contains "invoke-restmethod"
        or Cmd contains "start-bitstransfer"
        or Cmd contains "webclient",
    HasObfuscation =
        Cmd contains "frombase64string"
        or Cmd contains "frombase64chararray"
        or Cmd contains "-encodedcommand"
        or Cmd contains " -enc "
        or Cmd contains " -join "
        or Cmd contains ".replace("
        or Cmd contains "gzipstream"
        or Cmd contains "deflatestream",
    HasMemoryExecution =
        Cmd contains "virtualalloc"
        or Cmd contains "virtuallalloc"
        or Cmd contains "marshal.copy"
        or Cmd contains "callwindowproc"
        or Cmd contains "createthread"
        or Cmd contains "ntcreatethreadex"
        or Cmd contains "getdelegateforfunctionpointer",
    HasReflection =
        Cmd contains "system.reflection.assembly"
        or Cmd contains "assembly.load"
        or Cmd contains "system.runtime.interopservices.marshal",
    HasRemcosIOC =
        Cmd contains "remcos"
        or Cmd contains "xlab22"
        or Cmd contains "311.hta"
        or Cmd contains "24.ps1",
    HasPublicFolder =
        Cmd contains "\\users\\public\\",
    HasRegistryPersistence =
        Cmd contains "\\software\\microsoft\\windows\\currentversion\\run"
        or Cmd contains "reg add"
//
// Behavioral scoring
//
| extend DetectionScore =
      iff(IsMshtaParent, 2, 0)
    + iff(HasDefenderExclusion, 2, 0)
    + iff(HasHiddenBypass, 1, 0)
    + iff(HasDownload, 1, 0)
    + iff(HasObfuscation, 1, 0)
    + iff(HasMemoryExecution, 2, 0)
    + iff(HasReflection, 1, 0)
    + iff(HasPublicFolder, 1, 0)
    + iff(HasRegistryPersistence, 2, 0)
    + iff(HasRemcosIOC, 2, 0)
//
// Detection threshold
//
| where
    (IsMshtaParent and
        (HasDefenderExclusion or HasHiddenBypass or HasDownload))
    or (HasMemoryExecution and
        (HasObfuscation or HasReflection))
    or DetectionScore >= 4
//
// Explain why the event matched
//
| extend DetectionReason = strcat(
    iff(IsMshtaParent, "MSHTA parent process; ", ""),
    iff(HasDefenderExclusion, "Windows Defender exclusion modification; ", ""),
    iff(HasHiddenBypass, "Hidden PowerShell with execution policy bypass; ", ""),
    iff(HasDownload, "Payload download indicators; ", ""),
    iff(HasObfuscation, "PowerShell obfuscation/decoding; ", ""),
    iff(HasMemoryExecution, "Shellcode/memory execution indicators; ", ""),
    iff(HasReflection, ".NET reflection/API invocation; ", ""),
    iff(HasPublicFolder, "Users Public directory reference; ", ""),
    iff(HasRegistryPersistence, "Registry persistence indicators; ", ""),
    iff(HasRemcosIOC, "Remcos campaign indicator; ", "")
)
| project
    TimeGenerated,
    Computer,
    Account,
    NewProcessName,
    ParentProcessName,
    CommandLine,
    DetectionScore,
    DetectionReason
| order by TimeGenerated desc
```
