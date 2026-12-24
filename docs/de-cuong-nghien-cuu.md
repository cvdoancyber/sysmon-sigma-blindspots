# Đề cương nghiên cứu

**Đề tài:** Điểm mù do cấu hình log — phân tích tĩnh xem luật Sigma nào không bao giờ kích hoạt được dưới một
cấu hình Sysmon, kiểm chứng bằng phát lại dữ liệu tấn công, và tự sinh bản vá cấu hình.

## 1. Bối cảnh và vấn đề

Một SOC dựa trên Windows thường ghép hai thứ do hai cộng đồng khác nhau viết:

- **cấu hình cảm biến** — Sysmon được triển khai với một tệp lọc (SwiftOnSecurity, sysmon-modular, ion-storm…)
  để giữ khối lượng log ở mức chịu được: mỗi loại sự kiện chỉ ghi những gì khớp `include` và không khớp `exclude`;
- **logic phát hiện** — luật Sigma của SigmaHQ (hơn 3.500 luật), mỗi luật tìm một mẫu cụ thể trong sự kiện.

Không ai kiểm tra hai thứ này có khớp nhau không. Một luật tìm `ImageLoaded` kết thúc bằng `\evil.dll` là vô dụng
nếu cấu hình tắt ImageLoad; một luật về khoá registry bị tạo là vô dụng nếu cấu hình loại trừ mọi sự kiện
`EventType is CreateKey`. Luật vẫn "được bật" trong SIEM, bảng phủ ATT&CK vẫn xanh, nhưng luật không bao giờ có
dữ liệu để kích hoạt — một **điểm mù thầm lặng**.

Bằng chứng từ thực tiễn cho thấy đây là vấn đề lớn: báo cáo Blue Report 2025 của Picus (theo The Hacker News) quy
50% số lần luật phát hiện thất bại cho vấn đề thu thập log
([The Hacker News, 2025](https://thehackernews.com/2025/08/why-siem-rules-fail-and-how-to-fix-them.html));
Yamato Security ước tính với thiết lập audit mặc định của Windows chỉ dùng được khoảng 10–20% luật Sigma
([EnableWindowsLogSettings](https://github.com/Yamato-Security/EnableWindowsLogSettings)). Cả hai đều là đo đạc
thực nghiệm hoặc ước lượng thủ công; chưa có cách nào *chứng minh*, cho một cấu hình và một bộ luật cụ thể, luật
nào chắc chắn chết và vì sao.

## 2. Tổng quan và khoảng trống nghiên cứu

**Nghiên cứu về hệ sinh thái luật Sigma.** Virkud, Wang và Bates đo động lực đóng góp và kiểm soát chất lượng
của kho Sigma; họ ghi nhận đánh giá luật mang tính không chính thức, và nêu rõ đánh giá hiệu quả từng luật là ngoài
phạm vi vì phụ thuộc triển khai
([Virkud et al. 2026](https://www.usenix.org/conference/usenixsecurity26/presentation/virkud)). Long và Evans
phân tích theo thời gian sự tiến hoá của luật trong Sigma và Splunk Security Content và ghi nhận rằng tác động của
nhiều lần sửa không thể suy ra chỉ từ văn bản luật nếu không biết schema và telemetry thực tế
([Long & Evans 2026](https://arxiv.org/abs/2605.05383)). Dhananjeyan và U đo việc các loại
trừ (exclusion) tích luỹ và tồn tại trong SigmaHQ qua chín năm
([Dhananjeyan & U 2026](https://arxiv.org/abs/2608.31062)); công trình chỉ dùng văn bản luật và lịch sử commit,
không xét cấu hình thu thập. Uetz và cộng sự chỉ ra kẻ tấn công có thể né luật SIEM phổ biến và đề xuất phát hiện
né tránh; khi rà soát thủ công 292 luật process-creation, họ đánh giá 12 luật là hỏng
([Uetz et al. 2024](https://arxiv.org/abs/2311.10197)). Không công trình nào trong số này kiểm tra luật có thể kích
hoạt hay không với dữ liệu thực sự được thu, cũng không dùng phân tích tính thoả được. Teuwen và cộng sự nghiên cứu
thiết kế luật IDS mạng ít nhiễu cho SOC
([Teuwen et al. 2025](https://doi.org/10.1145/3708821.3710823)) (chưa đọc toàn văn).

**Phân tích tĩnh chính sách.** Bài toán "quy tắc này có bao giờ có hiệu lực không" đã được giải cho tường lửa:
phân loại xung đột và quy tắc bị che (shadowing) của Al-Shaer và Hamed
([Al-Shaer & Hamed 2005](https://doi.org/10.1109/JSAC.2005.854119)) (chưa đọc toàn văn), bộ công cụ FIREMAN dùng
biểu diễn ký hiệu để kiểm tra cấu hình tường lửa
([Yuan et al. 2006](https://doi.org/10.1109/SP.2006.16)) (chưa đọc toàn văn), và tự động giải quyết bất thường
([Bringhenti et al. 2023](https://doi.org/10.1109/ACCESS.2023.3328194)) (chưa đọc toàn văn). Ở đó cả hai phía cùng
một ngôn ngữ (gói tin, dải địa chỉ); ở đây hai ngôn ngữ khác nhau (bộ lọc Sysmon và luật Sigma) gặp nhau trên các
trường chuỗi với `contains`, tiền tố, hậu tố và wildcard.

**Công cụ thực tiễn.** sysmon-modular, dự án EDR Telemetry và các bảng phủ ATT&CK mô tả *loại* telemetry nào được
thu, không phải luật cụ thể nào thấy được dữ liệu của nó; các nền tảng mô phỏng tấn công chỉ kiểm tra những kỹ thuật
đã chạy.

**Khoảng trống.** Chưa có công trình nào phân tích hình thức sự tương tác giữa *cấu hình thu thập* và *logic phát
hiện*: luật nào chắc chắn chết, luật nào chắc chắn thấy đủ dữ liệu, quy tắc lọc nào chịu trách nhiệm, và sửa cấu
hình thế nào với chi phí nhỏ nhất.

## 3. Câu hỏi nghiên cứu

- **RQ1.** Dưới các cấu hình Sysmon công khai phổ biến, bao nhiêu luật Sigma chắc chắn chết, bao nhiêu chắc chắn
  phủ trọn, và nguyên nhân là gì (loại sự kiện không ghi, include, loại trừ cụ thể nào)?
- **RQ2.** Phân loại tĩnh có khớp với hành vi thực trên dữ liệu tấn công không (luật "chết" giữ 0 cảnh báo, luật
  "phủ trọn" giữ mọi cảnh báo)?
- **RQ3.** Có tự sinh được bản vá cấu hình làm luật chết sống lại, được kiểm chứng hình thức, với khối lượng log
  tăng thêm đo được không?

## 4. Phương pháp

1. Hình thức hoá ngữ nghĩa lọc của Sysmon theo tài liệu và cài đặt bộ mô phỏng chính xác.
2. Mã hoá luật Sigma và bộ lọc Sysmon thành công thức trên nguyên tử chuỗi; chứng minh bổ đề chứng nhân để đưa bài
   toán về SAT; giải bằng Z3, lấy lõi không thoả được để chỉ ra quy tắc lọc chịu trách nhiệm.
3. Phân loại mỗi luật (phủ trọn / một phần / chết / chưa quyết định), đúng đắn dưới phép xấp xỉ trên.
4. Tự sinh bản vá: include suy ra từ luật, thu hẹp loại trừ bằng điều kiện phủ định; kiểm lại bằng bộ phân tích.
5. Phát lại sự kiện Sysmon của OTRF Security-Datasets qua từng cấu hình và cấu hình đã vá.

Chi tiết: [METHOD.md](METHOD.md).

## 5. Dữ liệu

- SigmaHQ (commit ghim) — 2.254 luật cho kênh Sysmon.
- Năm cấu hình: SwiftOnSecurity, Neo23x0 (fork), ion-storm, sysmon-modular (balanced và excludes-only).
- OTRF Security-Datasets — 124 bộ dữ liệu tấn công Windows (giấy phép MIT).

## 6. Đánh giá

- Tính đúng của thủ tục quyết định: so với lý thuyết chuỗi của Z3 trên thể hiện ngẫu nhiên; mã hoá so với bộ mô phỏng.
- Tính đúng của phân loại: số luật "chết" còn cảnh báo và số luật "phủ trọn" mất cảnh báo khi phát lại (kỳ vọng 0).
- Bản vá: số luật chết trước/sau, số sự kiện thêm, cảnh báo khôi phục, vi phạm đơn điệu (kỳ vọng 0).
- Tái lập: CI chạy lại toàn bộ và so từng byte kết quả.

## 7. Đóng góp

1. Mô hình hình thức đầu tiên của tương tác cấu hình Sysmon × luật Sigma, với thủ tục quyết định chính xác cho
   phân mảnh chuỗi và chứng minh đúng đắn cho cả "chết" lẫn "phủ trọn".
2. Đo đạc trên năm cấu hình công khai và toàn bộ luật Sysmon của SigmaHQ, chỉ ra quy tắc lọc cụ thể gây chết.
3. Tự sinh bản vá có kiểm chứng và đo chi phí khối lượng.
4. Công cụ mã nguồn mở `blindspots check` cho người vận hành SOC kiểm tra cấu hình của chính mình.

## 8. Hạn chế và đạo đức

Nghiên cứu thuần phòng thủ, chỉ dùng dữ liệu và cấu hình công khai. Giới hạn kỹ thuật: [METHOD.md §8](METHOD.md#8-giới-hạn).

## Tài liệu tham khảo

- Virkud, A., Wang, G., Bates, A. (2026). Credible Threat Detection? Measuring Contribution Dynamics and Quality
  Control in a Crowdsourced Threat Detection Ecosystem. *USENIX Security 2026*.
  https://www.usenix.org/conference/usenixsecurity26/presentation/virkud
- Long, M., Evans, D. (2026). Evolution of Log-Based Detection Rules in Public Repositories. arXiv:2605.05383.
- Dhananjeyan, S., U, K. (2026). The Exclusion Ratchet: False-Positive Suppression Accumulates and Persists in
  Detection Rule Repositories. arXiv:2608.31062.
- Uetz, R., Herzog, M., Hackländer, L., Schwarz, S., Henze, M. (2024). You Cannot Escape Me: Detecting Evasions of
  SIEM Rules in Enterprise Networks. *USENIX Security 2024*. arXiv:2311.10197.
- Teuwen, K. T. W., Mulders, T., Zambon, E., Allodi, L. (2025). Ruling the Unruly: Designing Effective, Low-Noise Network Intrusion Detection Rules
  for Security Operations Centers. *ASIA CCS 2025*, 1428–1441. https://doi.org/10.1145/3708821.3710823 (chưa đọc toàn văn).
- Al-Shaer, E., Hamed, H., Boutaba, R., Hasan, M. (2005). Conflict classification and analysis of distributed
  firewall policies. *IEEE JSAC* 23(10), 2069–2084. https://doi.org/10.1109/JSAC.2005.854119 (chưa đọc toàn văn).
- Yuan, L., Chen, H., Mai, J., Chuah, C.-N., Su, Z., Mohapatra, P. (2006). FIREMAN: a toolkit for firewall modeling
  and analysis. *IEEE S&P 2006*. https://doi.org/10.1109/SP.2006.16 (chưa đọc toàn văn).
- Bringhenti, D., Seno, L., Valenza, F. (2023). An Optimized Approach for Assisted Firewall Anomaly Resolution.
  *IEEE Access* 11, 119693–119710. https://doi.org/10.1109/ACCESS.2023.3328194 (chưa đọc toàn văn).
- de Moura, L., Bjørner, N. (2008). Z3: An Efficient SMT Solver. *TACAS 2008*.
  https://doi.org/10.1007/978-3-540-78800-3_24
- Microsoft Sysinternals. Sysmon. https://learn.microsoft.com/sysinternals/downloads/sysmon
- Picus Security, Blue Report 2025, theo The Hacker News (2025).
  https://thehackernews.com/2025/08/why-siem-rules-fail-and-how-to-fix-them.html
- Yamato Security. EnableWindowsLogSettings. https://github.com/Yamato-Security/EnableWindowsLogSettings
