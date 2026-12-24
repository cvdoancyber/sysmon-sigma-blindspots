# sysmon-sigma-blindspots

**Điểm mù do cấu hình log**: luật Sigma nào *không bao giờ kích hoạt được* dưới một cấu hình Sysmon — chứng minh
bằng phân tích tĩnh (SAT), kiểm chứng bằng phát lại dữ liệu tấn công, và tự sinh bản vá cấu hình.

[![ci](https://github.com/cvdoancyber/sysmon-sigma-blindspots/actions/workflows/ci.yml/badge.svg)](https://github.com/cvdoancyber/sysmon-sigma-blindspots/actions/workflows/ci.yml)

## Vấn đề

SOC chạy luật Sigma trên log Sysmon, còn Sysmon chạy với một tệp cấu hình lọc để giảm khối lượng. Luật và cấu hình
do hai cộng đồng khác nhau viết và không ai kiểm tra chúng khớp nhau. Một luật tìm DLL lạ là vô dụng nếu cấu hình
tắt ImageLoad; một luật về khoá registry bị tạo là vô dụng nếu cấu hình loại trừ mọi `EventType is CreateKey`. Luật
vẫn "bật", bảng phủ ATT&CK vẫn xanh, nhưng luật không bao giờ có dữ liệu để kích hoạt.

Công cụ này trả lời, cho một cấu hình và một bộ luật cụ thể, với chứng minh:

- luật nào **chết** — không sự kiện nào luật có thể cảnh báo được ghi lại — và quy tắc lọc nào gây ra;
- luật nào **phủ trọn** — mọi sự kiện luật có thể cảnh báo đều được ghi;
- luật nào **một phần**, và vì sao (khe include, bị loại trừ, chết ở một số Event ID);
- và sinh **bản vá cấu hình** làm luật chết sống lại, được bộ phân tích kiểm lại.

## Kết quả chính

<!-- BEGIN:headline -->
- **2.254 luật Sigma** cho kênh Sysmon (SigmaHQ `9860d0e`) được phân tích tĩnh dưới **5 cấu hình Sysmon công khai**. Mỗi cấu hình khiến **9–184 luật chết** (được chứng minh là không sự kiện nào luật có thể cảnh báo được ghi lại), trong đó 5–89 luật mức cao/nghiêm trọng; chỉ 4–256 luật được chứng minh là phủ trọn.
- **Phát lại 543.933 sự kiện Sysmon** của OTRF Security-Datasets (237 luật có cảnh báo khi ghi mọi thứ): không luật "chết" nào còn giữ cảnh báo và không luật "phủ trọn" nào mất cảnh báo — không trường hợp nào trái với phân loại tĩnh.
- **Bản vá cấu hình tự sinh** (thêm include suy ra từ luật, thu hẹp loại trừ), được bộ phân tích kiểm lại, không làm mất sự kiện nào đang được ghi: SwiftOnSecurity: 184 → 3 luật chết, sự kiện được ghi 0,51% → 15,98%, +2.140 cảnh báo; Neo23x0: 31 → 3 luật chết, sự kiện được ghi 1,84% → 1,87%, +18 cảnh báo; ion-storm: 23 → 3 luật chết, sự kiện được ghi 2,78% → 3,08%, +1.500 cảnh báo; sysmon-modular (balanced): 10 → 3 luật chết, sự kiện được ghi 1,71% → 1,71%, +2 cảnh báo; sysmon-modular (chỉ loại trừ): 9 → 3 luật chết, sự kiện được ghi 31,90% → 31,93%, +0 cảnh báo. 3 luật còn chết vì chỉ sống được khi ghi toàn bộ một loại sự kiện — bản vá không tự bật cả loại.
<!-- END:headline -->

<!-- BEGIN:table -->
| Cấu hình | Quy tắc lọc | Phủ trọn | Một phần | Chết | % sự kiện ghi | % luật có cảnh báo còn kích hoạt | Chết sau vá |
|---|---:|---:|---:|---:|---:|---:|---:|
| SwiftOnSecurity | 724 | 13 | 2.057 | **184** | 0,5% | 72,6% | 3 |
| Neo23x0 | 2.619 | 15 | 2.208 | **31** | 1,8% | 80,2% | 3 |
| ion-storm | 2.544 | 256 | 1.975 | **23** | 2,8% | 76,8% | 3 |
| sysmon-modular (balanced) | 1.624 | 4 | 2.240 | **10** | 1,7% | 81,0% | 3 |
| sysmon-modular (chỉ loại trừ) | 698 | 27 | 2.218 | **9** | 31,9% | 95,8% | 3 |

*2.254 luật; số sự kiện và cảnh báo tính trên 543.933 sự kiện Sysmon của 124 bộ dữ liệu.*
<!-- END:table -->

![Phân loại tĩnh](docs/figures/fig1_classes.png)

![Kiểm chứng bằng phát lại](docs/figures/fig2_replay.png)

![Đánh đổi khối lượng và phát hiện](docs/figures/fig3_tradeoff.png)

Chi tiết và mọi bảng: [docs/RESULTS.md](docs/RESULTS.md). Các phép sửa của bản vá: [docs/PATCHES.md](docs/PATCHES.md).

## Kiểm tra cấu hình của bạn

```sh
pip install git+https://github.com/cvdoancyber/sysmon-sigma-blindspots
git clone --depth 1 https://github.com/SigmaHQ/sigma
blindspots check sysmonconfig.xml --sigma sigma --min-level high \
    --patch sysmonconfig.patched.xml --json verdicts.json
```

Lệnh in số luật theo lớp, liệt kê luật chết (mức ≥ `--min-level`) kèm nguyên nhân và id quy tắc lọc chịu trách nhiệm
(ví dụ `RegistryEvent/exclude#2`: quy tắc thứ 2 của các bộ lọc exclude RegistryEvent), và ghi cấu hình đã vá. Bản
vá giữ nguyên chú thích (kể cả phần giấy phép) của tệp gốc; hãy xem lại khối lượng log trước khi triển khai.

## Cách hoạt động

1. **Ngữ nghĩa Sysmon** (include/exclude, ưu tiên exclude, `RuleGroup`, toán tử không phân biệt hoa thường) được
   cài đặt chính xác trong một bộ mô phỏng.
2. **Thủ tục quyết định.** Luật Sigma và bộ lọc Sysmon được mã hoá thành công thức trên nguyên tử chuỗi (bằng, tiền
   tố, hậu tố, chứa, wildcard). Một bổ đề chứng nhân cho thấy tính thoả được của tập literal trên một trường chỉ phụ
   thuộc các kiểm tra cặp, nên bài toán trở thành SAT; Z3 giải, lõi không thoả được chỉ ra quy tắc lọc chịu trách
   nhiệm.
3. **Đúng đắn.** Điều kiện ngoài phân mảnh (regex, CIDR, từ khoá…) thành biến tự do: luật mã hoá chứa luật thật, nên
   kết luận "chết" và "phủ trọn" luôn đúng; cái giá chỉ là có thể bỏ sót.
4. **Bản vá.** Thêm include mà luật kéo theo; thu hẹp loại trừ `E` thành `E AND NOT N`. Cả hai chỉ làm tập sự kiện
   được ghi lớn lên; bộ phân tích kiểm lại sau mỗi vòng.
5. **Kiểm chứng.** Phát lại mọi sự kiện Sysmon của OTRF Security-Datasets qua từng cấu hình: luật chết phải giữ 0
   cảnh báo, luật phủ trọn phải giữ mọi cảnh báo.

Chi tiết và chứng minh: [docs/METHOD.md](docs/METHOD.md). Đề cương và tổng quan tài liệu:
[docs/de-cuong-nghien-cuu.md](docs/de-cuong-nghien-cuu.md).

## Tái lập

```sh
pip install -e ".[dev]"
make test          # kiểm thử, gồm so thủ tục quyết định với lý thuyết chuỗi của Z3
make experiment    # tải nguồn ghim trong data/sources.lock, chạy toàn bộ nghiên cứu (~30 phút trên 2 nhân)
make report        # hình, docs/RESULTS.md, docs/PATCHES.md và các khối sinh tự động của README
```

Kết quả tất định (khối luật cố định, mỗi khối một tiến trình fork mới, `rlimit` của Z3, `PYTHONHASHSEED=0`). CI chạy
lại toàn bộ nghiên cứu từ nguồn ghim và so từng byte `results/` cùng các tài liệu sinh ra.

## Cấu trúc

| Đường dẫn | Nội dung |
|---|---|
| `src/blindspots/sysmon.py` | Bộ phân tích cú pháp và mô phỏng lọc của Sysmon, schema trường |
| `src/blindspots/sigma.py`, `ir.py` | Biên dịch luật Sigma (pySigma) sang biểu diễn trung gian và bộ đánh giá |
| `src/blindspots/smt.py` | Mã hoá, thủ tục quyết định, phân loại luật, lõi không thoả được |
| `src/blindspots/patch.py` | Tự sinh và áp dụng bản vá cấu hình |
| `src/blindspots/experiment.py` | Nghiên cứu: phân tích tĩnh, sửa, phát lại |
| `src/blindspots/report/` | Hình và tài liệu sinh từ `results/` |
| `results/` | `static.json`, `replay.json`, `repair.json`, `verdicts.csv` (mọi luật × cấu hình), `per_rule_replay.csv` |
| `data/sources.lock` | Commit ghim của SigmaHQ, OTRF Security-Datasets và năm cấu hình |

## Giới hạn

Ngữ nghĩa Sysmon được hình thức hoá theo tài liệu, chưa kiểm chứng trên Sysmon thật; bản vá chưa được nạp thử vào
Sysmon; "loại sự kiện không nhắc tới thì không ghi" là giả định và được tách riêng; bộ dữ liệu phát lại được thu với
cấu hình rộng nên chỉ đo được mất mát so với những gì đã thu. Xem [docs/METHOD.md §8](docs/METHOD.md#8-giới-hạn).

## Giấy phép

Mã nguồn: MIT. Dữ liệu và cấu hình được phân tích thuộc về tác giả của chúng và không được phân phối lại ở đây; xem
[NOTICE](NOTICE).
