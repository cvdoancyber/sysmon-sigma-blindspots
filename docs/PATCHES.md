# Bản vá tự sinh cho năm cấu hình

<!-- Tệp này được sinh bởi `blindspots report` từ results/repair.json; đừng sửa tay. -->

Mỗi mục là một phép sửa của biến thể "mọi mức". `narrow` thêm điều kiện phủ định vào quy tắc loại trừ (theo id của tệp gốc); `remove` xoá quy tắc; `include` thêm một nhóm include mới. Cấu hình đã vá đầy đủ được sinh lại bằng `make experiment` (thư mục `.cache/patches/`) hoặc `blindspots check … --patch`.

## SwiftOnSecurity

Luật chết 184 → 3 sau 1 vòng.

- **narrow** `DnsQuery/exclude#13` (`QueryName end with .microsoft.com`): thêm `AND Image not end with \quickassist.exe` — cho 1 luật
- **narrow** `RegistryEvent/exclude#11` (`TargetObject contains \Control\WMI\Autologger\`): thêm `AND Details is not dword (0x00000000)` — cho 1 luật
- **narrow** `RegistryEvent/exclude#2` (`EventType is CreateKey`): thêm `AND TargetObject not end with \software\appdatalow\software\microsoft\3a861d62-51e0-7c9d-ab0e-15700f2219a4 AND TargetObject excludes \software\netwire AND TargetObject excludes \software\microsoft\windows\currentversion\explorer\volumecaches\` — cho 3 luật
- **include** `FileDelete`: 62 quy tắc cho 13 luật, ví dụ: `Image end with \spoolsv.exe AND TargetFilename contains c:\windows\system32\spool\drivers\x64\3\`; `TargetFilename end with :zone.identifier`; `Image end with \cmd.exe AND TargetFilename end with .vhd`; `Image end with \cmd.exe AND TargetFilename end with .bac`; …
- **include** `FileDeleteDetected`: 62 quy tắc cho 13 luật, ví dụ: `Image end with \spoolsv.exe AND TargetFilename contains c:\windows\system32\spool\drivers\x64\3\`; `TargetFilename end with :zone.identifier`; `Image end with \cmd.exe AND TargetFilename end with .vhd`; `Image end with \cmd.exe AND TargetFilename end with .bac`; …
- **include** `FileExecutableDetected`: 1 quy tắc cho 1 luật, ví dụ: `TargetFilename end with .sed`
- **include** `ImageLoad`: 512 quy tắc cho 124 luật, ví dụ: `Image end with \spoolsv.exe AND ImageLoaded end with .dll AND ImageLoaded contains \windows\system32\spool\drivers\x64\3\`; `Image end with \spoolsv.exe AND ImageLoaded end with .dll AND ImageLoaded contains \windows\system32\spool\drivers\x64\4\`; `ImageLoaded is c:\windows\adfs\version.dll`; `Image end with \msdtc.exe AND ImageLoaded is c:\windows\oci.dll`; …
- **include** `PipeEvent`: 8 quy tắc cho 8 luật, ví dụ: `PipeName is \redsun`; `PipeName is \psexesvc`; `PipeName is \microsoft##wid\tsql\query`; `PipeName is \psexesvc AND Image contains :\users\public\`; …
- **include** `ProcessAccess`: 268 quy tắc cho 29 luật, ví dụ: `TargetImage end with \verclsid.exe AND GrantedAccess is 0x1fffff AND CallTrace contains \|unknown( AND CallTrace contains vbe7.dll`; `TargetImage end with \verclsid.exe AND GrantedAccess is 0x1fffff AND SourceImage contains \microsoft office\ AND CallTrace contains \|unknown`; `SourceImage is c:\program files\internet explorer\iediagcmd.exe AND TargetImage begin with \\ AND TargetImage end with \route.exe`; `SourceImage is c:\program files\internet explorer\iediagcmd.exe AND TargetImage begin with \\ AND TargetImage end with \netsh.exe`; …
- **include** `ProcessTampering`: 1 quy tắc cho 1 luật, ví dụ: `Type is image is replaced`

## Neo23x0

Luật chết 31 → 3 sau 1 vòng.

- **narrow** `DnsQuery/exclude#14` (`QueryName end with .microsoft.com`): thêm `AND Image not end with \quickassist.exe` — cho 1 luật
- **narrow** `RegistryEvent/exclude#11` (`TargetObject contains \Control\WMI\Autologger\`): thêm `AND Details is not dword (0x00000000)` — cho 1 luật
- **narrow** `RegistryEvent/exclude#2` (`EventType is CreateKey`): thêm `AND TargetObject not end with \software\appdatalow\software\microsoft\3a861d62-51e0-7c9d-ab0e-15700f2219a4 AND TargetObject excludes \software\netwire AND TargetObject excludes \software\microsoft\windows\currentversion\explorer\volumecaches\` — cho 3 luật
- **include** `FileDelete`: 62 quy tắc cho 13 luật, ví dụ: `Image end with \spoolsv.exe AND TargetFilename contains c:\windows\system32\spool\drivers\x64\3\`; `TargetFilename end with :zone.identifier`; `Image end with \cmd.exe AND TargetFilename end with .vhd`; `Image end with \cmd.exe AND TargetFilename end with .bac`; …
- **include** `FileDeleteDetected`: 62 quy tắc cho 13 luật, ví dụ: `Image end with \spoolsv.exe AND TargetFilename contains c:\windows\system32\spool\drivers\x64\3\`; `TargetFilename end with :zone.identifier`; `Image end with \cmd.exe AND TargetFilename end with .vhd`; `Image end with \cmd.exe AND TargetFilename end with .bac`; …
- **include** `ImageLoad`: 24 quy tắc cho 8 luật, ví dụ: `ImageLoaded is c:\windows\adfs\version.dll`; `Image end with \msdtc.exe AND ImageLoaded is c:\windows\oci.dll`; `ImageLoaded is c:\windows\system32\microsoftaccounttokenprovider.dll`; `ImageLoaded begin with c:\windows\assembly\ AND Image end with \excel.exe`; …
- **include** `ProcessTampering`: 1 quy tắc cho 1 luật, ví dụ: `Type is image is replaced`

## ion-storm

Luật chết 23 → 3 sau 1 vòng.

- **narrow** `DnsQuery/exclude#38` (`QueryName end with .microsoft.com`): thêm `AND Image not end with \quickassist.exe` — cho 1 luật
- **narrow** `ProcessAccess/exclude#3` (`(TargetImage image lsass.exe AND SourceImage excludes any C:\Windows\system32\w32tm.exe;C:\Windows\System32\ping.exe;C:\Windows\System32\net.exe;C:\Windows\System32\net1.exe;C:\Windows\SYSTEM32\HOSTNAME.EXE;C:\Programdata\sysmon\sysmon.exe;C:\Programdata\sysmon\sysmon64.exe;C:\Program Files\Windows Defender\MsMpEng.exe;C:\Program Files (x86)\BeAnywhere Support Express\;C:\Program Files (x86)\CheckPoint\;C:\Program Files (x86)\Common Files\Intuit\QuickBooks\;C:\Program Files (x86)\Fortinet\;C:\Program Files (x86)\Trend Micro\;C:\Program Files\Adobe\Adobe Creative Cloud Experience\;C:\Program Files\CheckPoint\;C:\Program Files\Fortinet\;C:\Program Files\Realtek;C:\Program Files\Trend Micro\;C:\ProgramData\Microsoft\Windows Defender\platform\;C:\Program Files (x86)\Lenovo\;snmpd.exe;taskmgr;:\Windows\System32\smss.exe;:\Windows\system32\wininit.exe;\Bin\FMS.exe;)`): thêm `AND GrantedAccess not end with 30 AND GrantedAccess not end with 50 AND GrantedAccess not end with 70 AND GrantedAccess not end with 90 AND GrantedAccess not end with b0 AND GrantedAccess not end with d0 AND GrantedAccess not end with f0 AND GrantedAccess not end with 18 AND GrantedAccess not end with 38 AND GrantedAccess not end with 58 AND GrantedAccess not end with 78 AND GrantedAccess not end with 98 AND GrantedAccess not end with b8 AND GrantedAccess not end with d8 AND GrantedAccess not end with f8 AND GrantedAccess not end with 1a AND GrantedAccess not end with 3a AND GrantedAccess not end with 5a AND GrantedAccess not end with 7a AND GrantedAccess not end with 9a AND GrantedAccess not end with ba AND GrantedAccess not end with da AND GrantedAccess not end with fa AND GrantedAccess not end with 0x14c2 AND GrantedAccess not begin with 0x1418 AND GrantedAccess not begin with 0x1438 AND GrantedAccess not begin with 0x143a AND GrantedAccess not begin with 0x1f0fff AND GrantedAccess not begin with 0x1f1fff AND GrantedAccess not begin with 0x1f2fff AND GrantedAccess not begin with 0x1f3fff AND GrantedAccess not begin with 0x40` — cho 1 luật
- **narrow** `ProcessAccess/exclude#7` (`(CallTrace not begin with C:\Windows\SYSTEM32\ntdll.dll AND CallTrace not begin with C:\Windows\SYSTEM32\win32u.dll AND CallTrace not begin with C:\Windows\SYSTEM32\wow64win.dll)`): thêm `AND CallTrace not begin with unknown AND GrantedAccess is not 0x1fffff` — cho 2 luật
- **include** `FileDelete`: 62 quy tắc cho 13 luật, ví dụ: `Image end with \spoolsv.exe AND TargetFilename contains c:\windows\system32\spool\drivers\x64\3\`; `TargetFilename end with :zone.identifier`; `Image end with \cmd.exe AND TargetFilename end with .vhd`; `Image end with \cmd.exe AND TargetFilename end with .bac`; …
- **include** `FileDeleteDetected`: 62 quy tắc cho 13 luật, ví dụ: `Image end with \spoolsv.exe AND TargetFilename contains c:\windows\system32\spool\drivers\x64\3\`; `TargetFilename end with :zone.identifier`; `Image end with \cmd.exe AND TargetFilename end with .vhd`; `Image end with \cmd.exe AND TargetFilename end with .bac`; …
- **include** `PipeEvent`: 2 quy tắc cho 4 luật, ví dụ: `PipeName is \redsun`; `PipeName is \microsoft##wid\tsql\query`

## sysmon-modular (balanced)

Luật chết 10 → 3 sau 1 vòng.

- **narrow** `DnsQuery/exclude#131` (`QueryName end with .microsoft.com`): thêm `AND Image not end with \quickassist.exe` — cho 1 luật
- **narrow** `RegistryEvent/exclude#32` (`EventType is CreateKey`): thêm `AND TargetObject not end with \software\appdatalow\software\microsoft\3a861d62-51e0-7c9d-ab0e-15700f2219a4 AND TargetObject excludes \software\netwire AND TargetObject excludes \software\microsoft\windows\currentversion\explorer\volumecaches\` — cho 3 luật
- **narrow** `RegistryEvent/exclude#48` (`TargetObject contains \OpenWithProgids`): thêm `AND TargetObject excludes \software\classes\.wav\openwithprogids\` — cho 1 luật
- **narrow** `RegistryEvent/exclude#66` (`TargetObject contains \Control\WMI\Autologger\`): thêm `AND Details is not dword (0x00000000)` — cho 1 luật
- **include** `RegistryEvent`: 1 quy tắc cho 1 luật, ví dụ: `TargetObject is hklm\system\currentcontrolset\control\minint\(default)`

## sysmon-modular (chỉ loại trừ)

Luật chết 9 → 3 sau 1 vòng.

- **narrow** `DnsQuery/exclude#131` (`QueryName end with .microsoft.com`): thêm `AND Image not end with \quickassist.exe` — cho 1 luật
- **narrow** `RegistryEvent/exclude#32` (`EventType is CreateKey`): thêm `AND TargetObject not end with \software\appdatalow\software\microsoft\3a861d62-51e0-7c9d-ab0e-15700f2219a4 AND TargetObject excludes \software\netwire AND TargetObject excludes \software\microsoft\windows\currentversion\explorer\volumecaches\` — cho 3 luật
- **narrow** `RegistryEvent/exclude#48` (`TargetObject contains \OpenWithProgids`): thêm `AND TargetObject excludes \software\classes\.wav\openwithprogids\` — cho 1 luật
- **narrow** `RegistryEvent/exclude#66` (`TargetObject contains \Control\WMI\Autologger\`): thêm `AND Details is not dword (0x00000000)` — cho 1 luật
