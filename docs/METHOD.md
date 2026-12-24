# Phương pháp

Tài liệu này mô tả chính xác điều mà công cụ chứng minh, cách chứng minh, và vì sao kết luận "chết" và
"phủ trọn" là đúng (sound) dù một phần điều kiện của luật Sigma được xấp xỉ.

## 1. Ngữ nghĩa lọc của Sysmon

Theo tài liệu của Sysinternals ([Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)):

- mọi điều kiện so sánh giá trị trường của sự kiện **không phân biệt hoa thường**; các toán tử: `is`, `is not`,
  `is any`, `contains`, `contains any`, `contains all`, `excludes`, `excludes any`, `excludes all`,
  `begin with`, `not begin with`, `end with`, `not end with`, `less than`, `more than`, `image`;
- mỗi loại sự kiện (ProcessCreate, NetworkConnect, …) có thể có bộ lọc `include` và `exclude`; **khớp
  exclude được ưu tiên**: sự kiện khớp một quy tắc loại trừ bị bỏ, nếu không thì được ghi khi loại đó không
  có bộ lọc include hoặc khi khớp một quy tắc include;
- quy tắc trong một `RuleGroup` kết hợp theo `groupRelation` (`or`/`and`, mặc định `and`); phần tử
  `<Rule groupRelation=…>` kết hợp các điều kiện của chính nó (mặc định `and`); bộ lọc nằm ngoài
  `RuleGroup` OR các quy tắc trên cùng một trường và AND các trường khác nhau (schema > 4.1);
- bộ lọc không có quy tắc nào khớp với không gì cả: `include` rỗng không ghi gì, `exclude` rỗng không bỏ gì;
- Event ID 4, 16, 255 (trạng thái dịch vụ, đổi cấu hình, lỗi) không lọc được;
- loại sự kiện **không được nhắc tới** trong cấu hình được coi là không ghi (giả định này được báo cáo riêng
  thành nguyên nhân "loại sự kiện không nhắc tới").

`src/blindspots/sysmon.py` cài đặt đúng ngữ nghĩa này (bộ mô phỏng dùng khi phát lại) và đánh số mọi quy tắc
lọc bằng id ổn định (`ProcessCreate/exclude#17`: quy tắc thứ 17 của các bộ lọc exclude ProcessCreate, theo
thứ tự trong tệp).

## 2. Mô hình sự kiện và phân mảnh chuỗi

Một sự kiện là một ánh xạ từ tên trường tới chuỗi chữ thường; các trường độc lập và không bị ràng buộc gì
khác. Mô hình này chứa mọi sự kiện thật (và nhiều hơn), nên "không có sự kiện nào trong mô hình" kéo theo
"không có sự kiện thật nào". Trường số được giả định ghi ở dạng thập phân chuẩn (như Sysmon ghi cổng, PID).

Cả hai phía đều là tổ hợp Boolean của **nguyên tử chuỗi** trên một trường: `eq c` (bằng), `pre p` (bắt đầu
bằng), `suf s` (kết thúc bằng), `con c` (chứa), và mẫu wildcard dương `glob` (đoạn cố định xen `*`).
Toán tử Sysmon dịch thẳng sang nguyên tử (`image x` = `eq x` hoặc `suf \x` khi `x` không có `\`).

## 3. Thủ tục quyết định

**Bổ đề (chứng nhân).** Một tập literal (nguyên tử hoặc phủ định của nguyên tử) trên một trường là thoả được
khi và chỉ khi nó qua các kiểm tra cặp sau:

1. nhiều nhất một `eq` dương; nếu có `eq c` dương thì mọi literal khác phải đúng với giá trị `c`;
2. các `pre` dương nằm trên một chuỗi (mỗi cái là tiền tố của cái dài nhất), tương tự các `suf` dương;
3. một literal dương kéo theo literal khác khi có quan hệ chuỗi con: `pre a`, `suf a`, `con a` với `b` là chuỗi
   con của `a` kéo theo `con b`; `glob` kéo theo tiền tố, hậu tố cố định và từng đoạn của nó;
4. không literal âm nào bị các literal dương kéo theo.

*Chứng minh (chiều khó).* Khi không có `eq` dương, gọi `P` là tiền tố dương dài nhất, `S` là hậu tố dương dài
nhất, `c1…cm` các chuỗi `con` dương và các đoạn giữa của mẫu `glob`, `ω` là một ký tự không xuất hiện trong
literal nào. Chuỗi `w = P ω c1 ω … ω cm ω S` thoả mọi literal dương (mỗi `glob` khớp vì đoạn đầu nằm trong `P`,
đoạn cuối trong `S`, đoạn giữa xuất hiện theo thứ tự). Với literal âm: `w ≠ c` với mọi hằng `c` (vì `w` chứa `ω`);
`w` bắt đầu bằng `q` chỉ khi `q` là tiền tố của `P` (nếu không, `q` hoặc rẽ nhánh khỏi `P` hoặc phải chứa `ω`),
khi đó `pre q` bị `pre P` kéo theo — loại trừ bởi (4); tương tự cho hậu tố; mọi chuỗi con không chứa `ω` của `w`
là chuỗi con của một literal dương, nên `con d` âm chỉ sai khi bị kéo theo — loại trừ bởi (4). ∎

Do đó bài toán là **mệnh đề**: mỗi nguyên tử là một biến Boolean, các kiểm tra cặp thành mệnh đề, và Z3 giải
như một bài toán SAT. Ràng buộc tiền tố/hậu tố được mã hoá tuyến tính bằng một cây trie (biến của nút kéo theo
biến của nút cha, mỗi nút rẽ nhánh có nhiều nhất một nhánh đúng, `eq` tới nút của nó và không sâu hơn), thay
cho mã hoá theo cặp. `tests/test_smt.py` so thủ tục này với lý thuyết chuỗi của Z3 trên 400 thể hiện ngẫu
nhiên (cả thoả được lẫn không), và so mã hoá bộ lọc với bộ mô phỏng trên 6.000 sự kiện ngẫu nhiên.

Mỗi truy vấn có giới hạn tài nguyên `rlimit` của Z3 (tất định, không như giới hạn thời gian); vượt giới hạn cho
kết quả "chưa quyết định".

## 4. Mã hoá luật Sigma và tính đúng đắn

Luật Sigma được biên dịch (pySigma) sang một biểu diễn trung gian rồi mã hoá theo **cực tính**:

- lá chuỗi (`eq`/`startswith`/`endswith`/`contains`), wildcard dương, số nguyên, `null` → nguyên tử chính xác;
- `EventID: n` → hằng đúng/sai theo Event ID đang xét;
- lá phân biệt hoa thường (`|cased`): giữ dạng không phân biệt hoa thường ở vị trí dương (yếu hơn luật thật),
  thành biến tự do ở vị trí âm;
- regex, CIDR, so sánh số, tham chiếu trường, từ khoá, `exists`, wildcard `?`, wildcard dưới phủ định → biến
  Boolean tự do.

Như vậy công thức mã hoá `R̂` **chứa** mọi sự kiện mà luật thật `R` cảnh báo: `R ⊆ R̂`. Với `L` là tập sự kiện
cấu hình ghi (mã hoá chính xác):

- **chết** khi `R̂ ∧ L` không thoả được với mọi Event ID của luật — kéo theo `R ∧ L = ∅`;
- **phủ trọn** khi `R̂ ∧ ¬L` không thoả được — kéo theo `R ⊆ L`;
- **một phần** khi luật sống nhưng không phủ trọn; cờ *khe include* (một sự kiện của luật không khớp include
  nào), *bị loại trừ* (một sự kiện khớp quy tắc loại trừ), *chết ở một số Event ID*.

Cùng một phép xấp xỉ trên (over-approximation) làm cả hai kết luận đúng đắn; cái giá là có thể bỏ sót luật chết
thật (báo "một phần" thay vì "chết"), không bao giờ ngược lại. Số luật có lá xấp xỉ được báo cáo.

**Nguyên nhân.** Ràng buộc của cấu hình được đặt sau các biến chọn (selector): một cho toàn bộ include, một cho
mỗi quy tắc loại trừ (hoặc mỗi bộ lọc loại trừ quan hệ AND). Khi truy vấn không thoả được, lõi không thoả được
tối thiểu (`core.minimize`) chỉ ra include và/hoặc chính các quy tắc loại trừ chịu trách nhiệm.

## 5. Tự sinh bản vá

Với một luật chết ở Event ID `e`:

- **Thêm include.** Tính một công thức `F` mà luật *kéo theo*: tuyển của các hội điều kiện Sysmon
  (`implied`): lá dương → điều kiện tương ứng (`eq`→`is`, `startswith`→`begin with`, …; wildcard → tiền tố, hậu
  tố, các đoạn); AND → phân phối (bỏ bớt hội tử khi tuyển quá 64 nhánh — vẫn bị kéo theo); OR → hợp các nhánh
  (bỏ cuộc nếu một nhánh không suy ra được gì); phủ định, regex, từ khoá → không suy ra gì. Mỗi nhánh của `F` thành
  một quy tắc include (một `<Rule groupRelation="and">` khi có nhiều điều kiện) trong một `RuleGroup` mới. Vì
  `R ⇒ F`, mọi sự kiện luật cảnh báo đều khớp include mới.
- **Thu hẹp loại trừ.** Với quy tắc loại trừ `E` trong lõi, chọn `N`: tuyển các điều kiện trên **một** trường mà
  mọi nhánh của `F` đều kéo theo, ưu tiên trường mà `E` không kiểm tra (nếu `E ⇒ N` thì `E ∧ ¬N` rỗng — tương
  đương xoá) và điều kiện cụ thể nhất. `E` trở thành `E AND NOT N` (dùng `not end with`, `excludes`, `is not`,
  `not begin with`); `<Rule groupRelation="or">` được tách thành các `AND`. Không có `N` thì xoá `E` (với bộ lọc
  quan hệ AND: làm rỗng cả bộ lọc).

Cả hai phép sửa chỉ làm tập sự kiện được ghi lớn lên (đơn điệu), nên không luật nào đang sống có thể chết vì bản
vá. Sau mỗi vòng, bộ phân tích kiểm lại các luật còn chết trên cấu hình đã vá; tối đa 4 vòng. Phát lại kiểm tra
tính đơn điệu trên từng sự kiện (số vi phạm phải bằng 0).

## 6. Phát lại dữ liệu tấn công

Mọi sự kiện Sysmon của 124 bộ dữ liệu Windows trong OTRF Security-Datasets được khớp với mọi luật có Event ID
tương ứng (**cảnh báo tham chiếu** — như thể mọi sự kiện đều được ghi), rồi lọc qua từng cấu hình bằng bộ mô
phỏng. Kiểm chứng: luật *chết* phải giữ 0 cảnh báo, luật *phủ trọn* phải giữ mọi cảnh báo. Đây là kiểm tra thực
nghiệm độc lập với bộ giải: bộ mô phỏng và bộ đánh giá luật làm việc trên giá trị cụ thể, không qua phép trừu tượng.

Bộ dữ liệu được thu với cấu hình Sysmon rất rộng, nên phát lại chỉ đo được mất mát *so với những gì đã được thu*;
sự kiện mà cấu hình thu ban đầu đã bỏ thì không có mặt.

**Chuẩn hoá `EventType`.** Một số bản ghi NXLog mất `EventType` của Sysmon (NXLog ghi đè bằng trường cùng tên
của nó, pipeline sau đó đổi tên thành `EventTypeOrignal`). Với Event ID 13, 14, 17, 18, `EventType` cố định theo
ID (`SetValue`, `RenameKey`, `CreatePipe`, `ConnectPipe`) và được khôi phục; bản ghi Event ID 12 (`CreateKey`,
`DeleteKey`, `DeleteValue`) không khôi phục được nên bị loại khỏi phát lại. Số lượng được ghi trong
`results/replay.json`.

## 7. Tính tất định và tái lập

- Luật được phân tích theo khối cố định 100 luật; mỗi khối chạy trong một tiến trình con fork mới
  (`maxtasksperchild=1`), nên Z3 nhận đúng một chuỗi truy vấn bất kể số worker hay thứ tự lập lịch.
- Z3 dùng `rlimit` thay vì giới hạn thời gian; `PYTHONHASHSEED=0`; phiên bản ghim: z3-solver 4.15.4.0,
  pySigma 2.4.0, Python 3.13.
- Mọi nguồn dữ liệu được ghim theo commit trong `data/sources.lock` và tải bằng `scripts/fetch_data.sh`.
- CI chạy lại toàn bộ thí nghiệm và so từng byte `results/*.json`, `results/*.csv` và tài liệu sinh ra.

## 8. Giới hạn

- Kết luận dựa trên ngữ nghĩa Sysmon như tài liệu mô tả; chưa kiểm chứng trên Sysmon thật (bộ mô phỏng và bộ
  phân tích dùng chung một cách đọc tài liệu).
- Danh sách trường dùng để sinh bản vá lấy theo schema 4.90; bản vá chưa được nạp thử vào Sysmon.
- "Loại sự kiện không nhắc tới thì không ghi" là giả định (Sysmon không có tệp cấu hình thì chỉ ghi một số loại
  mặc định); nguyên nhân này được tách riêng trong mọi bảng.
- Luật dùng trường không có trong sự kiện Sysmon (ví dụ luật được viết cho log khác nhưng gắn nhãn Sysmon) có thể
  bị coi là sống dù thực tế không bao giờ khớp: phân tích không mô hình hoá việc trường vắng mặt theo loại sự kiện.
- Bản vá chỉ bảo đảm luật *có thể* kích hoạt; khối lượng thêm được đo trên bộ dữ liệu, không phải trên môi trường
  của người dùng.
