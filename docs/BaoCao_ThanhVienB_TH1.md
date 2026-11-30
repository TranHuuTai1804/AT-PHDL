# Chương TH1 — Sai tham số Boot Sector (SC, SB, SF)

**Phụ trách:** Thành viên B — Trần Đăng Khoa (21120089). **Mã nguồn:** `case1.py`, gọi từ `BaiLam.case1()`; dùng lại lõi `fat32.py` của Thành viên A. **Kiểm thử:** `tests/test_case1.py`.

**Minh chứng:** mọi số liệu dưới đây lấy từ ảnh nhóm `12345/fat32/case1.img` và nhật ký `logs/case1.log.jsonl` (58 dòng). Ký hiệu "[Lk]" là dòng thứ k của nhật ký. Ký hiệu theo giáo trình: SC = số sector/cluster, SB = số sector vùng Boot Sector (reserved), NF = số bảng FAT, SF = số sector/bảng FAT, SV = tổng số sector, SS = SB + NF × SF = sector đầu vùng dữ liệu.

## 1. Chẩn đoán

### 1.1. Byte bị sửa

Theo đề, ba trường được ghi giá trị sai nhưng hợp lệ về hình thức, ở cả sector 0 lẫn bản sao sector 6 (`BPB_BkBootSec` = 6, offset bản sao = 6 × 512 + offset trường = 0xC00 + F).

| Trường | Offset sector 0 | Offset sector 6 | Byte đang ghi | Giá trị ghi | Giá trị đúng | Byte đúng |
| --- | --- | --- | --- | --- | --- | --- |
| `BPB_SecPerClus` (SC) | 0x0D (13) | 0xC0D (3085) | `10` | 16 | **8** | `08` |
| `BPB_RsvdSecCnt` (SB) | 0x0E (14) | 0xC0E (3086) | `28 00` | 40 | **32** | `20 00` |
| `BPB_FATSz32` (SF) | 0x24 (36) | 0xC24 (3108) | `0D 04 00 00` | 1037 | **1024** | `00 04 00 00` |

```text
# Sector 0 — offset 0x000
00000000  EB 58 90 6D 6B 66 73 2E 66 61 74 00 02 10 28 00  .X.mkfs.fat...(.
00000010  02 00 00 00 00 F8 00 00 3F 00 20 00 00 00 00 00  ........?. .....
00000020  FC FF 0F 00 0D 04 00 00 00 00 00 00 02 00 00 00  ................
00000030  01 00 06 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
000001F0  00 00 00 00 00 00 00 00 00 00 00 00 00 00 55 AA  ..............U.

# Sector 6 (bản sao) — offset 0xC00 = 6 × 512
00000C00  EB 58 90 6D 6B 66 73 2E 66 61 74 00 02 10 28 00  .X.mkfs.fat...(.
00000C10  02 00 00 00 00 F8 00 00 3F 00 20 00 00 00 00 00  ........?. .....
00000C20  FC FF 0F 00 0D 04 00 00 00 00 00 00 02 00 00 00  ................
00000C30  01 00 06 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
```

Đọc từ hexdump: `0x0D` = `10` → SC = 16; `0x0E–0x0F` = `28 00` → SB = 40; `0x24–0x27` = `0D 04 00 00` → SF = 1 037. Các trường còn đúng: `0x0B–0x0C` = `00 02` (bps 512), `0x10` = `02` (NF), `0x15` = `F8` (media), `0x20–0x23` = `FC FF 0F 00` (SV = 1 048 572), `0x2C–0x2F` = `02 00 00 00` (RootClus), `0x30` = `01 00` (FSInfo), `0x32` = `06 00` (bản sao). Toàn bộ 512 byte của sector 6 giống hệt sector 0, nên bản sao không giúp sửa được.

Các trường còn lại dùng được: bps = 512 (0x0B), NF = 2 (0x10), media = 0xF8 (0x15), SV = 1 048 572 (0x20), RootClus = 2 (0x2C), FSInfo = 1 (0x30), bản sao = 6 (0x32) [L2–L11].

### 1.2. Phát hiện bằng cách nào

Đề cho biết *loại* hỏng, nhưng chương trình phải tự chứng minh bằng byte rằng giá trị đang ghi sai. Bước chẩn đoán đọc volume theo đúng SC/SB/SF đang ghi rồi kiểm từng hệ quả:

| Phép kiểm theo BPB đang ghi | Kết quả | Dòng |
| --- | --- | --- |
| Bản sao sector 6 | Giống hệt sector 0 → bản sao cũng sai, không dùng để sửa được | [L12–L13] |
| Hình thức: SC lũy thừa 2; SB > sector FSInfo/bản sao; SF > 0; SS < SV | Đều thỏa (đúng mô tả "sai nhưng hợp lệ về hình thức") | [L14–L17] |
| Ràng buộc SF ≥ ⌈(n + 2) × 4 / 512⌉ với n = (1 048 572 − 2 114) div 16 = 65 403 | Cần 511, có 1 037 → **vẫn thỏa**; riêng phép này không bắt được lỗi | [L18] |
| Chữ ký bảng FAT tại FAT#0 = 40 × 512 = **0x5000** | `00 00 00 00 …` → **không phải bảng FAT** | [L19] |
| Chữ ký tại FAT#1 = (40 + 1037) × 512 = **0x86A00** | `00 00 00 00 …` → **không phải bảng FAT** | [L20] |
| Thư mục gốc (cluster 2) tại SS = 40 + 2 × 1037 = 2 114 → **0x108400** | `4F 3E EA DE C0 3C …`, không entry hợp lệ nào → **không phải bảng thư mục** | [L21] |

```text
# FAT#0 theo BPB đang ghi: 40 × 512 = 0x5000
00005000  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
# FAT#1 theo BPB đang ghi: (40 + 1037) × 512 = 0x86A00
00086A00  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
# Thư mục gốc theo BPB đang ghi: SS = 2 114 → 2 114 × 512 = 0x108400
00108400  4F 3E EA DE C0 3C F0 4E 65 78 D7 B9 54 11 09 33  O>...<.Nex..T..3
```

Kết luận [L22]: BPB đang ghi không nhất quán với dữ liệu trên đĩa, nên không dùng SC/SB/SF đang ghi mà suy lại từ các cấu trúc khác. Ba phép kiểm hình thức đều thỏa cho thấy không thể phát hiện lỗi nếu chỉ nhìn Boot Sector; phải đối chiếu với vùng FAT và vùng dữ liệu.

## 2. Cơ sở lý thuyết và nguồn dư thừa

SC, SB, SF chỉ quyết định **vị trí** của các vùng (FAT_k = SB + k × SF; SS = SB + NF × SF; sector(N) = SS + (N − 2) × SC). Đề cam kết các cấu trúc còn lại nguyên vẹn, nên nội dung bảng FAT, thư mục, FSInfo và dữ liệu vẫn đúng, chỉ là bị đọc ở sai chỗ. Vì vậy có thể dò ngược vị trí của chúng để suy ra ba tham số.

| Nguồn dư thừa | Vì sao tin được | Suy ra |
| --- | --- | --- |
| Hai phần tử đầu bảng FAT: FAT[0] = `0x0FFFFF00 \| media` (`F8 FF FF 0F`), FAT[1] = EOC | Do công cụ định dạng ghi, không phụ thuộc tập tin; media lấy từ 0x15 (còn đúng) | SB = sector đầu tiên mang chữ ký |
| NF = 2 bảng FAT là bản sao của nhau | Hệ thống ghi đồng thời cả hai bảng; đề không làm sai bảng FAT ở TH1 | SF = khoảng cách giữa hai bảng giống nhau từng byte |
| Entry `.` của thư mục con chứa chính số cluster của thư mục, `..` trỏ thư mục cha (= 0 nếu cha là gốc) | Là entry tự tham chiếu, chỉ đúng khi đọc đúng vị trí cluster | SC: chỉ SC đúng mới đưa cluster 3 tới đúng chỗ có `.` |
| Độ dài chuỗi FAT của mỗi tập tin = ⌈size / (512 × SC)⌉ | Chuỗi FAT và kích thước trong entry được ghi độc lập | Kiểm SC |
| Ràng buộc SF ≥ ⌈(n + 2) × 4 / bps⌉ | Bảng FAT phải đủ chỗ cho mọi cluster | Loại SC quá nhỏ (chỉ là cận dưới) |
| FSInfo: số cluster trống F (0x1E8) + số cluster đã dùng U = n | Độc lập với bảng thư mục; chỉ là gợi ý nhưng còn hợp lệ ở ảnh nhóm | Kiểm chứng SC |
| Chữ ký đầu tập tin (JPEG `FF D8 FF`, PNG `89 50 4E 47`, PDF `%PDF-`, văn bản in được) | Nội dung tập tin không bị sửa | Kiểm chứng toàn bộ bố cục |

## 3. Thuật toán

### 3.1. SB và SF

Quét **đầu từng sector** (bước 512 byte, bỏ sector 0, 1, 6, 7) tìm mẫu `F8 FF FF` rồi kiểm đủ chữ ký 8 byte. Ảnh nhóm cho đúng 2 vị trí: sector 32 (0x4000) và 1056 (0x84000) [L23]. Mẫu `F8 FF FF 0F` cũng xuất hiện **bên trong** bảng (FAT[2] của thư mục gốc ở 0x4008), nên chỉ xét đầu sector và luôn kiểm bằng phép so bảng: với cặp (32, 1056), SF = 1056 − 32 = 1024, và 1024 × 512 = 524 288 byte của hai bảng giống hệt nhau [L24]. Kết luận SB = 32 [L25], SF = 1024 [L26].

```text
# FAT#0 thật: 32 × 512 = 0x4000
00004000  F8 FF FF 0F FF FF FF 0F F8 FF FF 0F FF FF FF 0F  ................
# FAT#1 thật: (32 + 1024) × 512 = 0x84000
00084000  F8 FF FF 0F FF FF FF 0F F8 FF FF 0F FF FF FF 0F  ................
```

FAT[0] = `F8 FF FF 0F` (= 0x0FFFFF00 | 0xF8), FAT[1] = `FF FF FF 0F` (EOC). Byte `0x4008–0x400B` = `F8 FF FF 0F` là FAT[2] (EOC của thư mục gốc), trùng mẫu chữ ký nhưng không nằm ở đầu sector, nên bị bỏ qua.

### 3.2. SC

Với SB, SF đã biết thì SS = 32 + 2 × 1024 = 2 080 → vùng dữ liệu ở **0x104000**, không phụ thuộc SC. Thử mọi SC ∈ {1, 2, …, 128} và chấm điểm = 100 × (thư mục con khớp `.`/`..`) − 100 × (thư mục sai) + 10 × (tập tin có độ dài chuỗi khớp) − 10 × (tập tin sai) [L27–L34]:

| SC | Kết quả | Lý do |
| --- | --- | --- |
| 1, 2, 4 | loại (−1) | n = (1 048 572 − 2 080) div SC = 1 046 492 / 523 246 / 261 623 vượt sức chứa bảng 1024 × 512 / 4 − 2 = 131 070 phần tử |
| **8** | **150** | Cluster 3 (DATA) ở 0x104000 + 1 × 4096 = **0x105000** có `.` (cluster 3) và `..` (0); 5/5 tập tin có độ dài chuỗi khớp |
| 16 | −100 | Cluster 3 rơi vào 0x104000 + 8192 = 0x106000 = `FF D8 FF E0` (đầu JPEG), không phải `.` |
| 32, 64, 128 | −100 | Cluster 3 rơi vào 0x108000 / 0x10C000 / 0x114000, không có `.` |

```text
# DATA, cluster 3 khi SC = 8: 0x104000 + (3 − 2) × 4096 = 0x105000
00105000  2E 20 20 20 20 20 20 20 20 20 20 10 00 00 F3 B4  .          .....
00105010  72 5D 72 5D 00 00 F3 B4 72 5D 03 00 00 00 00 00  r]r]....r]......
00105020  2E 2E 20 20 20 20 20 20 20 20 20 10 00 00 F3 B4  ..         .....
00105030  72 5D 72 5D 00 00 F3 B4 72 5D 00 00 00 00 00 00  r]r]....r]......
```

Entry `.` (0x105000): tên `2E 20…`, thuộc tính `0x10` (thư mục) tại `0x10500B`, HI = `00 00` tại `0x105014`, LO = `03 00` tại `0x10501A` → cluster 3, đúng là chính nó. Entry `..` (0x105020): LO = `00 00` tại `0x10503A` → cluster 0, tức thư mục gốc.

Đối chiếu độ dài chuỗi với cluster 4 096 byte (lõi `fat32.py` in runs [L49–L53]): S19.JPG 126 865 B → ⌈126 865 / 4 096⌉ = 31 cluster, run [4, 31]; V07.PNG 247 602 B → 61, [35, 61]; K71.PDF 171 748 B → 42, [96, 42]; U94.TXT 153 B → 1, [138, 1]; Q65.JPG 293 248 B → 72, [139, 72]. Chọn SC = 8 [L35]. Kiểm tra chéo: n = 130 811, SF tối thiểu 1 022 ≤ 1 024 [L36]. Tổng kết sai/đúng: SC 16 → 8, SB 40 → 32, SF 1037 → 1024 [L37].

*Cách khác (tương đương):* có thể tính thẳng SC = (s − SS) / (N − 2) từ sector s chứa entry `.` có số cluster N. Nhóm chọn thử mọi giá trị để nhật ký ghi rõ lý do loại từng ứng viên.

### 3.3. Kiểm chứng độc lập

* **FSInfo** [L39]: F = `2A FE 01 00` = 130 602 (0x3E8), U = 209 phần tử FAT khác 0, F + U = 130 811 = n. Trong 8 giá trị SC, **chỉ SC = 8** cho n = F + U. Đây là bằng chứng thứ hai cho SC, độc lập với bảng thư mục.
* **Chữ ký tập tin** [L40–L45]: cluster đầu của 5 tập tin (tính bằng tham số đã suy ra) đều khớp loại: S19.JPG 0x106000 `FF D8 FF`, V07.PNG 0x125000 `89 50 4E 47`, K71.PDF 0x162000 `%PDF-`, U94.TXT 0x18C000 văn bản, Q65.JPG 0x18D000 `FF D8 FF`.

```text
# FSInfo: sector 1, offset 0x200; FSI_Free_Count tại 0x3E8
000003E0  00 00 00 00 72 72 41 61 2A FE 01 00 D2 00 00 00  ....rrAa*.......
# Đầu cluster đầu của 5 tập tin (0x104000 + (N − 2) × 4096)
00106000  FF D8 FF E0 00 10 4A 46 49 46 00 01 01 00 00 01  ......JFIF......   S19.JPG, N = 4
00125000  89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52  .PNG........IHDR   V07.PNG, N = 35
00162000  25 50 44 46 2D 31 2E 34 0A 25 E2 E3 CF D3 0A 31  %PDF-1.4.%.....1   K71.PDF, N = 96
0018C000  47 68 69 20 63 68 75 3A 20 6B 69 65 6D 20 74 72  Ghi chu: kiem tr   U94.TXT, N = 138
0018D000  FF D8 FF E0 00 10 4A 46 49 46 00 01 01 00 00 01  ......JFIF......   Q65.JPG, N = 139
```

Kiểm chứng chỉ ghi cảnh báo khi lệch (FSInfo chỉ là gợi ý), không làm dừng phục hồi.

### 3.4. Giả mã

```text
đọc BPB sector 0 (không tin SC, SB, SF); so với bản sao sector BkBootSec
chẩn đoán: kiểm hình thức, ràng buộc SF, chữ ký FAT tại SB và SB + SF, thư mục gốc theo BPB đang ghi
ung_vien ← các sector s (đầu sector, bỏ 0/FSInfo/bản sao) có FAT[0] = 0x0FFFFF00|media và FAT[1] = EOC
với mỗi cặp (sb, sb2) trong ung_vien, sf = sb2 − sb:
    nếu sb + k·sf ∈ ung_vien với mọi k < NF và NF bảng dài sf sector giống hệt nhau: chọn (SB, SF); dừng
với mỗi SC ∈ {1, 2, 4, …, 128}:
    nếu n(SC) + 2 > SF·bps/4: loại
    duyệt thư mục từ RootClus: kiểm '.'/'..' của thư mục con, độ dài chuỗi của tập tin → điểm
SC ← điểm cao nhất (hòa thì chọn nhỏ nhất và cảnh báo)
kiểm chéo ràng buộc SF; kiểm chứng FSInfo (n = F + U) và chữ ký đầu tập tin
đọc FAT, trích xuất mọi tập tin bằng lõi `fat32.py` (cắt đúng size, giữ đường dẫn)
```

Chương trình chỉ đọc ảnh đầu vào, không cố định offset hay giá trị nào của ảnh mẫu/ảnh nhóm.

## 4. Kết quả và kiểm thử

* **Ảnh nhóm:** khôi phục 5/5 tập tin vào `recovered/case1/` (kèm `SHA256SUMS`) [L54–L58], khoảng 1,2 giây.
* **Bộ mẫu giảng viên** (`selftest.py`): TH1 5/5 nội dung, 5/5 tên và đường dẫn.
* **`tests/test_case1.py`** (6 bài, sinh volume tại chỗ, chỉ thư viện chuẩn): sáu bộ hình học SC 1–32, SB 12–64 với giá trị sai khác nhau; chữ ký FAT giả đặt ở đầu sector SB + 5 của cả hai bảng; tập tin phân mảnh; FSInfo = 0xFFFFFFFF và FSInfo lỗi thời; chữ ký tập tin sai. Mọi bài kiểm cả SHA-256 nội dung, giá trị SC/SB/SF trong nhật ký và ảnh nguồn không đổi.

## 5. Hạn chế

* Cần NF ≥ 2 và hai bảng FAT giống hệt từng byte. Nếu hai bảng lệch (ví dụ cờ dirty ở FAT[1] chỉ ghi vào một bảng) hoặc NF = 1 thì không suy ra được SF. Ngoài phạm vi đề (TH1 giữ nguyên các cấu trúc khác), có thể mở rộng bằng cách bỏ 8 byte đầu khi so hai bảng.
* Chấm điểm SC dựa vào thư mục con có `.`/`..` và tập tin lớn hơn một cluster. Volume chỉ có tập tin rất nhỏ và không có thư mục con có thể hòa điểm (chương trình chọn SC nhỏ nhất và ghi cảnh báo); khi đó phép FSInfo vẫn phân biệt được nếu FSInfo còn hợp lệ.
* Giả định bps (0x0B), NF (0x10), media (0x15), SV (0x20), RootClus (0x2C) còn đúng, đúng như đề.
* Quét chữ ký đọc toàn bộ ảnh theo bước 512 byte (chỉ đọc đầu sector); với ảnh 512 MiB mất khoảng 1–13 giây tùy máy, dưới giới hạn 10 phút.
* Nhóm không cài `--repair`.
