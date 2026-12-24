# Kết quả

<!-- Tệp này được sinh bởi `blindspots report` từ results/*.json; đừng sửa tay. -->

## Tóm tắt

- **2.254 luật Sigma** cho kênh Sysmon (SigmaHQ `9860d0e`) được phân tích tĩnh dưới **5 cấu hình Sysmon công khai**. Mỗi cấu hình khiến **9–184 luật chết** (được chứng minh là không sự kiện nào luật có thể cảnh báo được ghi lại), trong đó 5–89 luật mức cao/nghiêm trọng; chỉ 4–256 luật được chứng minh là phủ trọn.
- **Phát lại 543.933 sự kiện Sysmon** của OTRF Security-Datasets (237 luật có cảnh báo khi ghi mọi thứ): không luật "chết" nào còn giữ cảnh báo và không luật "phủ trọn" nào mất cảnh báo — không trường hợp nào trái với phân loại tĩnh.
- **Bản vá cấu hình tự sinh** (thêm include suy ra từ luật, thu hẹp loại trừ), được bộ phân tích kiểm lại, không làm mất sự kiện nào đang được ghi: SwiftOnSecurity: 184 → 3 luật chết, sự kiện được ghi 0,51% → 15,98%, +2.140 cảnh báo; Neo23x0: 31 → 3 luật chết, sự kiện được ghi 1,84% → 1,87%, +18 cảnh báo; ion-storm: 23 → 3 luật chết, sự kiện được ghi 2,78% → 3,08%, +1.500 cảnh báo; sysmon-modular (balanced): 10 → 3 luật chết, sự kiện được ghi 1,71% → 1,71%, +2 cảnh báo; sysmon-modular (chỉ loại trừ): 9 → 3 luật chết, sự kiện được ghi 31,90% → 31,93%, +0 cảnh báo. 3 luật còn chết vì chỉ sống được khi ghi toàn bộ một loại sự kiện — bản vá không tự bật cả loại.

## 1. Dữ liệu và cấu hình

- SigmaHQ commit `9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072`: 2.254 luật dành cho kênh `Microsoft-Windows-Sysmon/Operational` (rules, rules-threat-hunting, rules-emerging-threats). Theo mức: nghiêm trọng 106, cao 1.122, thông tin 6, thấp 132, trung bình 888.
- OTRF Security-Datasets commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`: 124 bộ dữ liệu Windows, 543.933 sự kiện Sysmon được phát lại.

| Cấu hình | Commit | Tệp | Quy tắc lọc | Schema | Giấy phép |
|---|---|---|---:|---|---|
| SwiftOnSecurity | [`1836897`](https://github.com/SwiftOnSecurity/sysmon-config/blob/1836897f12fbd6a0a473665ef6abc34a6b497e31/sysmonconfig-export.xml) | `sysmonconfig-export.xml` | 724 | 4.50 | CC BY 4.0 |
| Neo23x0 | [`cfe23bf`](https://github.com/Neo23x0/sysmon-config/blob/cfe23bfa6197adfb0c76a4a644fab2f82a5f562f/sysmonconfig-export.xml) | `sysmonconfig-export.xml` | 2.619 | 4.90 | CC BY 4.0 (fork of SwiftOnSecurity) |
| ion-storm | [`94d353f`](https://github.com/ion-storm/sysmon-config/blob/94d353f219ce3c62ae01737c0b3d758631328dfa/sysmonconfig-export.xml) | `sysmonconfig-export.xml` | 2.544 | 4.90 | LGPL-2.1 |
| sysmon-modular (balanced) | [`a9ff298`](https://github.com/olafhartong/sysmon-modular/blob/a9ff298f6d228c181be71b213c73d111c6096f41/sysmonconfig.xml) | `sysmonconfig.xml` | 1.624 | 4.90 | MIT |
| sysmon-modular (chỉ loại trừ) | [`a9ff298`](https://github.com/olafhartong/sysmon-modular/blob/a9ff298f6d228c181be71b213c73d111c6096f41/sysmonconfig-excludes-only.xml) | `sysmonconfig-excludes-only.xml` | 698 | 4.90 | MIT |

Chế độ ghi của từng loại sự kiện có luật Sigma (loại không nhắc tới thì Sysmon không ghi):

| Loại sự kiện | SwiftOnSecurity | Neo23x0 | ion-storm | sysmon-modular (balanced) | sysmon-modular (chỉ loại trừ) |
|---|---|---|---|---|---|
| ProcessCreate | chỉ loại trừ | chỉ loại trừ | include | include | chỉ loại trừ |
| FileCreateTime | include | include | include | include | chỉ loại trừ |
| NetworkConnect | include | include | include | include | chỉ loại trừ |
| DriverLoad | chỉ loại trừ | include | include | chỉ loại trừ | chỉ loại trừ |
| ImageLoad | include rỗng (tắt) | include | include | include | chỉ loại trừ |
| CreateRemoteThread | chỉ loại trừ | chỉ loại trừ | include | include | chỉ loại trừ |
| RawAccessRead | include rỗng (tắt) | include rỗng (tắt) | include rỗng (tắt) | include rỗng (tắt) | include rỗng (tắt) |
| ProcessAccess | include rỗng (tắt) | include | include | include | chỉ loại trừ |
| FileCreate | include | include | include | include | chỉ loại trừ |
| RegistryEvent | include | include | include | include | chỉ loại trừ |
| FileCreateStreamHash | include | include | include | include | chỉ loại trừ |
| PipeEvent | include | include | include | include | chỉ loại trừ |
| WmiEvent | chỉ loại trừ | chỉ loại trừ | include | include | chỉ loại trừ |
| DnsQuery | chỉ loại trừ | chỉ loại trừ | include | chỉ loại trừ | chỉ loại trừ |
| FileDelete | không nhắc tới (không ghi) | không nhắc tới (không ghi) | include rỗng (tắt) | include rỗng (tắt) | include rỗng (tắt) |
| ProcessTampering | không nhắc tới (không ghi) | không nhắc tới (không ghi) | include | chỉ loại trừ | chỉ loại trừ |
| FileDeleteDetected | không nhắc tới (không ghi) | không nhắc tới (không ghi) | include rỗng (tắt) | include | chỉ loại trừ |
| FileBlockExecutable | không nhắc tới (không ghi) | không nhắc tới (không ghi) | không nhắc tới (không ghi) | include rỗng (tắt) | include rỗng (tắt) |
| FileBlockShredding | không nhắc tới (không ghi) | không nhắc tới (không ghi) | không nhắc tới (không ghi) | include rỗng (tắt) | include rỗng (tắt) |
| FileExecutableDetected | không nhắc tới (không ghi) | include | include | include | chỉ loại trừ |

## 2. Phân loại tĩnh

Mỗi luật được xếp vào một lớp, chứng minh bằng bộ giải SAT trên phép trừu tượng hoá chuỗi (docs/METHOD.md):
**phủ trọn** — mọi sự kiện luật có thể cảnh báo đều được ghi; **chết** — không sự kiện nào như thế được ghi; **một phần** — có cả hai; **chưa quyết định** — bộ giải hết hạn mức tài nguyên.

![Phân loại tĩnh](figures/fig1_classes.png)

Hình 1. (a) Tỷ lệ luật theo lớp tĩnh dưới mỗi cấu hình; (b) số luật chết theo nguyên nhân. Một luật một phần "chỉ do loại trừ" có sự kiện bị quy tắc loại trừ bỏ; "có khe include" có sự kiện không khớp include nào; "chết ở một số Event ID" sống ở ID này nhưng chết ở ID khác (luật registry, file delete).

| Cấu hình | Phủ trọn | Một phần: chỉ loại trừ | Một phần: có khe include | Một phần: chết ở vài ID | Chết | Chưa quyết định | Luật có lá xấp xỉ |
|---|---:|---:|---:|---:|---:|---:|---:|
| SwiftOnSecurity | 13 | 1.610 | 447 | 0 | **184** | 0 | 109 |
| Neo23x0 | 15 | 1.641 | 567 | 0 | **31** | 0 | 109 |
| ion-storm | 256 | 279 | 1.696 | 0 | **23** | 0 | 109 |
| sysmon-modular (balanced) | 4 | 323 | 1.903 | 14 | **10** | 0 | 109 |
| sysmon-modular (chỉ loại trừ) | 27 | 2.204 | 0 | 14 | **9** | 0 | 109 |

*Lá xấp xỉ: điều kiện ngoài phân mảnh chính xác (regex, CIDR, so sánh số, từ khoá…) được mã hoá thành biến tự do; điều này chỉ làm phép chứng minh "chết" và "phủ trọn" thận trọng hơn, không sai.*

### Luật chết theo nguyên nhân và mức

| Cấu hình | Loại sự kiện không nhắc tới | Include rỗng | Lọt mọi include | Bị loại trừ | Chết: nghiêm trọng | Chết: cao | Chết: trung bình | Chết: thấp/thông tin |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SwiftOnSecurity | 19 | 156 | 4 | 5 | 4 | 85 | 76 | 19 |
| Neo23x0 | 17 | 1 | 8 | 5 | 1 | 12 | 13 | 5 |
| ion-storm | 2 | 15 | 2 | 6 | 1 | 7 | 11 | 4 |
| sysmon-modular (balanced) | 0 | 3 | 1 | 6 | 0 | 6 | 2 | 2 |
| sysmon-modular (chỉ loại trừ) | 0 | 3 | 0 | 6 | 0 | 5 | 2 | 2 |

*Một luật có thể có nhiều nguyên nhân (ví dụ luật registry chết ở Event ID 12 vì loại trừ và ở 13 vì include), nên tổng các cột nguyên nhân có thể lớn hơn số luật chết.*

### Luật chết theo nhóm logsource

| Nhóm (số luật) | SwiftOnSecurity | Neo23x0 | ion-storm | sysmon-modular (balanced) | sysmon-modular (chỉ loại trừ) |
|---|---:|---:|---:|---:|---:|
| `image_load` (126) | 126 | 8 | 0 | 0 | 0 |
| `file_delete` (14) | 14 | 14 | 14 | 0 | 0 |
| `process_access` (29) | 29 | 0 | 3 | 0 | 0 |
| `registry_add` (3) | 3 | 3 | 0 | 3 | 3 |
| `sysmon` (4) | 3 | 2 | 2 | 2 | 2 |
| `registry_set` (227) | 1 | 1 | 0 | 3 | 2 |
| `pipe_created` (20) | 4 | 0 | 2 | 0 | 0 |
| `dns_query` (29) | 1 | 1 | 1 | 1 | 1 |
| `raw_access_thread` (1) | 1 | 1 | 1 | 1 | 1 |
| `process_tampering` (1) | 1 | 1 | 0 | 0 | 0 |
| `file_executable_detected` (1) | 1 | 0 | 0 | 0 | 0 |

### Luật chết dưới ít nhất bốn trong năm cấu hình

| Luật | Mức | Số cấu hình | Nguyên nhân (theo cấu hình) |
|---|---|---:|---|
| `rules/windows/sysmon/sysmon_file_block_executable.yml` | cao | 5 | SwiftOnSecurity: not-configured; Neo23x0: not-configured; ion-storm: not-configured; sysmon-modular (balanced): disabled; sysmon-modular (chỉ loại trừ): disabled |
| `rules/windows/sysmon/sysmon_file_block_shredding.yml` | cao | 5 | SwiftOnSecurity: not-configured; Neo23x0: not-configured; ion-storm: not-configured; sysmon-modular (balanced): disabled; sysmon-modular (chỉ loại trừ): disabled |
| `rules/windows/dns_query/dns_query_win_quickassist.yml` | thấp | 5 | SwiftOnSecurity: exclude; Neo23x0: exclude; ion-storm: exclude; sysmon-modular (balanced): exclude; sysmon-modular (chỉ loại trừ): exclude |
| `rules/windows/raw_access_thread/raw_access_thread_susp_disk_access_using_uncommon_tools.yml` | thấp | 5 | SwiftOnSecurity: disabled; Neo23x0: disabled; ion-storm: disabled; sysmon-modular (balanced): disabled; sysmon-modular (chỉ loại trừ): disabled |
| `rules-emerging-threats/2019/Malware/Ursnif/registry_add_malware_ursnif.yml` | cao | 4 | SwiftOnSecurity: exclude; Neo23x0: exclude; sysmon-modular (balanced): exclude; sysmon-modular (chỉ loại trừ): exclude |
| `rules-emerging-threats/2021/Malware/Netwire/registry_add_malware_netwire.yml` | cao | 4 | SwiftOnSecurity: exclude; Neo23x0: exclude; sysmon-modular (balanced): exclude; sysmon-modular (chỉ loại trừ): exclude |
| `rules/windows/registry/registry_set/registry_set_disable_autologger_sessions.yml` | cao | 4 | SwiftOnSecurity: exclude; Neo23x0: exclude; sysmon-modular (balanced): exclude; sysmon-modular (chỉ loại trừ): exclude |
| `rules/windows/registry/registry_add/registry_add_persistence_disk_cleanup_handler_entry.yml` | trung bình | 4 | SwiftOnSecurity: exclude; Neo23x0: exclude; sysmon-modular (balanced): exclude; sysmon-modular (chỉ loại trừ): exclude |

### Quy tắc loại trừ giết nhiều luật nhất

Mỗi quy tắc dưới đây nằm trong lõi không thoả được (unsat core) của ít nhất một luật chết: bỏ hoặc thu hẹp nó là điều kiện cần để luật đó sống lại.

| Cấu hình | Quy tắc (id) | Điều kiện | Số luật chết |
|---|---|---|---:|
| SwiftOnSecurity | `RegistryEvent/exclude#2` | `EventType is CreateKey` | 3 |
| SwiftOnSecurity | `DnsQuery/exclude#13` | `QueryName end with .microsoft.com` | 1 |
| SwiftOnSecurity | `RegistryEvent/exclude#11` | `TargetObject contains \Control\WMI\Autologger\` | 1 |
| Neo23x0 | `RegistryEvent/exclude#2` | `EventType is CreateKey` | 3 |
| Neo23x0 | `DnsQuery/exclude#14` | `QueryName end with .microsoft.com` | 1 |
| Neo23x0 | `RegistryEvent/exclude#11` | `TargetObject contains \Control\WMI\Autologger\` | 1 |
| ion-storm | `PipeEvent/exclude#1` | `EventType is ConnectPipe` | 2 |
| ion-storm | `ProcessAccess/exclude#7` | `(CallTrace not begin with C:\Windows\SYSTEM32\ntdll.dll AND CallTrace not begin with C:\Windows\SYSTEM32\win32u.dll AND CallTrace not begin with C:\Windows\SYSTEM32\wow64win.dll)` | 2 |
| ion-storm | `DnsQuery/exclude#38` | `QueryName end with .microsoft.com` | 1 |
| ion-storm | `ProcessAccess/exclude#3` | `(TargetImage image lsass.exe AND SourceImage excludes any C:\Windows\system32\w32tm.exe;C:\Windows\System32\ping.exe;C:\Windows\System32\net.exe;C:\Windows\System32\net1.exe;C:\Windows\SYSTEM32\HOSTNAME.EXE;C:\Programdata\sysmon\sysmon.exe;C:\Programdata\sysmon\sysmon64.exe;C:\Program Files\Windows Defender\MsMpEng.exe;C:\Program Files (x86)\BeAnywhere Support Express\;C:\Program Files (x86)\CheckPoint\;C:\Program Files (x86)\Common Files\Intuit\QuickBooks\;C:\Program Files (x86)\Fortinet\;C:\Program Files (x86)\Trend Micro\;C:\Program Files\Adobe\Adobe Creative Cloud Experience\;C:\Program Files\CheckPoint\;C:\Program Files\Fortinet\;C:\Program Files\Realtek;C:\Program Files\Trend Micro\;C:\ProgramData\Microsoft\Windows Defender\platform\;C:\Program Files (x86)\Lenovo\;snmpd.exe;taskmgr;:\Windows\System32\smss.exe;:\Windows\system32\wininit.exe;\Bin\FMS.exe;)` | 1 |
| sysmon-modular (balanced) | `RegistryEvent/exclude#32` | `EventType is CreateKey` | 3 |
| sysmon-modular (balanced) | `DnsQuery/exclude#131` | `QueryName end with .microsoft.com` | 1 |
| sysmon-modular (balanced) | `RegistryEvent/exclude#48` | `TargetObject contains \OpenWithProgids` | 1 |
| sysmon-modular (balanced) | `RegistryEvent/exclude#66` | `TargetObject contains \Control\WMI\Autologger\` | 1 |
| sysmon-modular (chỉ loại trừ) | `RegistryEvent/exclude#32` | `EventType is CreateKey` | 3 |
| sysmon-modular (chỉ loại trừ) | `DnsQuery/exclude#131` | `QueryName end with .microsoft.com` | 1 |
| sysmon-modular (chỉ loại trừ) | `RegistryEvent/exclude#48` | `TargetObject contains \OpenWithProgids` | 1 |
| sysmon-modular (chỉ loại trừ) | `RegistryEvent/exclude#66` | `TargetObject contains \Control\WMI\Autologger\` | 1 |

## 3. Kiểm chứng bằng phát lại dữ liệu tấn công

Mỗi sự kiện Sysmon của bộ dữ liệu được khớp với mọi luật (cảnh báo tham chiếu: như thể mọi sự kiện đều được ghi) rồi lọc qua từng cấu hình bằng bộ mô phỏng chính xác ngữ nghĩa lọc của Sysmon. Có 6.036 cảnh báo tham chiếu trên 5.542 sự kiện, từ 237 luật.

![Kiểm chứng bằng phát lại](figures/fig2_replay.png)

Hình 2. (a) Tỷ lệ cảnh báo tham chiếu còn giữ, cộng theo lớp tĩnh của luật; "–" là lớp không có luật nào có cảnh báo. (b) Luật một phần có cảnh báo tham chiếu, chia theo phần cảnh báo cấu hình còn giữ: không cảnh báo nào, một phần, hay tất cả — phần lớn rơi vào hai đầu.

| Cấu hình | % sự kiện ghi | % cảnh báo giữ | Luật còn kích hoạt | Luật chết còn cảnh báo | Luật phủ trọn mất cảnh báo |
|---|---:|---:|---:|---:|---:|
| SwiftOnSecurity | 0,51% | 22,9% | 172/237 | 0 | 0 |
| Neo23x0 | 1,84% | 48,9% | 190/237 | 0 | 0 |
| ion-storm | 2,78% | 24,0% | 182/237 | 0 | 0 |
| sysmon-modular (balanced) | 1,71% | 34,6% | 192/237 | 0 | 0 |
| sysmon-modular (chỉ loại trừ) | 31,90% | 71,4% | 227/237 | 0 | 0 |

| Cấu hình | Lớp tĩnh | Luật có cảnh báo | Cảnh báo tham chiếu | Cảnh báo giữ |
|---|---|---:|---:|---:|
| SwiftOnSecurity | covered | 2 | 14 | 14 (100,0%) |
| SwiftOnSecurity | dead | 36 | 2.305 | 0 (0,0%) |
| SwiftOnSecurity | partial | 199 | 3.717 | 1.369 (36,8%) |
| Neo23x0 | covered | 2 | 14 | 14 (100,0%) |
| Neo23x0 | dead | 4 | 183 | 0 (0,0%) |
| Neo23x0 | partial | 231 | 5.839 | 2.937 (50,3%) |
| ion-storm | covered | 27 | 69 | 69 (100,0%) |
| ion-storm | dead | 3 | 182 | 0 (0,0%) |
| ion-storm | partial | 207 | 5.785 | 1.380 (23,9%) |
| sysmon-modular (balanced) | dead | 3 | 167 | 0 (0,0%) |
| sysmon-modular (balanced) | partial | 234 | 5.869 | 2.086 (35,5%) |
| sysmon-modular (chỉ loại trừ) | covered | 3 | 15 | 15 (100,0%) |
| sysmon-modular (chỉ loại trừ) | dead | 2 | 165 | 0 (0,0%) |
| sysmon-modular (chỉ loại trừ) | partial | 232 | 5.856 | 4.294 (73,3%) |

![Đánh đổi khối lượng và phát hiện](figures/fig3_tradeoff.png)

Hình 3. Mỗi cấu hình là một điểm: trục ngang là tỷ lệ sự kiện Sysmon của bộ dữ liệu được ghi (thang log), trục dọc là tỷ lệ luật có cảnh báo tham chiếu còn kích hoạt. Mũi tên chỉ tới cấu hình đã vá.

## 4. Tự sinh bản vá cấu hình

Với mỗi luật chết: nếu bị include chặn (hoặc loại sự kiện không được ghi), thêm các quy tắc include suy ra từ chính luật (luật kéo theo chúng, nên mọi sự kiện luật cảnh báo đều được ghi); nếu bị loại trừ chặn, thu hẹp quy tắc loại trừ `E` thành `E AND NOT N` với `N` là điều kiện trên một trường mà luật kéo theo, hoặc xoá `E` khi không có `N`. Cả hai phép sửa chỉ làm tập sự kiện được ghi lớn lên; bộ phân tích kiểm lại cấu hình đã vá sau mỗi vòng. Danh sách sửa đầy đủ: [PATCHES.md](PATCHES.md) và `results/repair.json`.

| Cấu hình | Biến thể | Chết trước → sau | Vòng | Thu hẹp | Xoá | Nhóm include thêm | Quy tắc include thêm | Sự kiện thêm (so với gốc) | % sự kiện ghi: gốc → vá | Cảnh báo khôi phục | Luật hồi sinh có cảnh báo: tham chiếu → sau vá | Vi phạm đơn điệu |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| SwiftOnSecurity | mọi mức | 184 → 3 | 1 | 3 | 0 | 7 | 914 | +84.163 (3036,2%) | 0,51% → 15,98% | +2.140 | 34 → 34 | 0 |
| SwiftOnSecurity | cao + nghiêm trọng | 89 → 2 | 1 | 2 | 0 | 5 | 476 | +4.171 (150,5%) | 0,51% → 1,28% | +441 | 15 → 15 | 0 |
| Neo23x0 | mọi mức | 31 → 3 | 1 | 3 | 0 | 4 | 149 | +159 (1,6%) | 1,84% → 1,87% | +18 | 2 → 2 | 0 |
| Neo23x0 | cao + nghiêm trọng | 13 → 2 | 1 | 2 | 0 | 3 | 22 | +141 (1,4%) | 1,84% → 1,87% | +0 | 0 → 0 | 0 |
| ion-storm | mọi mức | 23 → 3 | 1 | 3 | 0 | 3 | 126 | +1.636 (10,8%) | 2,78% → 3,08% | +1.500 | 1 → 1 | 0 |
| ion-storm | cao + nghiêm trọng | 8 → 2 | 1 | 1 | 0 | 3 | 9 | +139 (0,92%) | 2,78% → 2,80% | +0 | 0 → 0 | 0 |
| sysmon-modular (balanced) | mọi mức | 10 → 3 | 1 | 4 | 0 | 1 | 1 | +4 (0,04%) | 1,71% → 1,71% | +2 | 1 → 1 | 0 |
| sysmon-modular (balanced) | cao + nghiêm trọng | 6 → 2 | 1 | 2 | 0 | 1 | 1 | +4 (0,04%) | 1,71% → 1,71% | +2 | 1 → 1 | 0 |
| sysmon-modular (chỉ loại trừ) | mọi mức | 9 → 3 | 1 | 4 | 0 | 0 | 0 | +182 (0,10%) | 31,90% → 31,93% | +0 | 0 → 0 | 0 |
| sysmon-modular (chỉ loại trừ) | cao + nghiêm trọng | 5 → 2 | 1 | 2 | 0 | 0 | 0 | +182 (0,10%) | 31,90% → 31,93% | +0 | 0 → 0 | 0 |

Sự kiện thêm theo Event ID (biến thể mọi mức / cao + nghiêm trọng):

- SwiftOnSecurity: ID 7: +78.558, ID 10: +5.443, ID 26: +139, ID 23: +17, ID 18: +3, ID 13: +2, ID 17: +1 / ID 10: +3.867, ID 7: +163, ID 26: +139, ID 13: +2
- Neo23x0: ID 26: +139, ID 23: +17, ID 13: +2, ID 7: +1 / ID 26: +139, ID 13: +2
- ion-storm: ID 10: +1.480, ID 26: +139, ID 23: +17 / ID 26: +139
- sysmon-modular (balanced): ID 13: +4 / ID 13: +4
- sysmon-modular (chỉ loại trừ): ID 13: +182 / ID 13: +182

Luật vẫn chết sau vá: luật không kéo theo điều kiện nào trên trường (chỉ có `EventID`, hoặc chỉ có điều kiện phủ định), nên chỉ sống khi ghi *toàn bộ* loại sự kiện. Bản vá không tự bật cả một loại sự kiện (khối lượng có thể rất lớn) mà để người vận hành quyết định:

- `rules/windows/raw_access_thread/raw_access_thread_susp_disk_access_using_uncommon_tools.yml` (Event ID 9, mức thấp): ion-storm, sysmon-modular (balanced), sysmon-modular (chỉ loại trừ), Neo23x0, SwiftOnSecurity
- `rules/windows/sysmon/sysmon_file_block_executable.yml` (Event ID 27, mức cao): ion-storm, sysmon-modular (balanced), sysmon-modular (chỉ loại trừ), Neo23x0, SwiftOnSecurity
- `rules/windows/sysmon/sysmon_file_block_shredding.yml` (Event ID 28, mức cao): ion-storm, sysmon-modular (balanced), sysmon-modular (chỉ loại trừ), Neo23x0, SwiftOnSecurity

## 5. Ghi chú dữ liệu

- Một số bản ghi NXLog trong bộ dữ liệu mất trường `EventType` của Sysmon (NXLog ghi đè bằng trường cùng tên của nó, sau đó bị đổi thành `EventTypeOrignal`). Với Event ID mà `EventType` cố định theo ID, giá trị được khôi phục: ID 13: 16.908, ID 14: 1, ID 17: 129, ID 18: 505. Bản ghi Event ID 12 (CreateKey/DeleteKey/DeleteValue) không khôi phục được nên bị loại khỏi phát lại: ID 12: 39.394.
- Kiểm tra danh sách trường của schema (dùng để sinh bản vá) với sự kiện Sysmon của bộ dữ liệu: mọi trường dữ liệu sự kiện đều có trong schema; ngoài schema chỉ còn `ERROR_EVT_UNRESOLVED`, `ProcessId`, `type` — trường do pipeline thu thập thêm (`type`; `ProcessId` trong bản ghi NXLog của Event ID 8 và 10, cùng giá trị với `SourceProcessId` ở bản ghi đã xem) hoặc lỗi hiển thị thông điệp (`ERROR_EVT_UNRESOLVED`), không phải trường Sysmon lọc được.
- Bản ghi thuộc các kênh khác (Security, PowerShell…) không dùng: 236.317.
- Phiên bản: Python 3.13, z3-solver 4.15.4.0, pySigma 2.4.0.
