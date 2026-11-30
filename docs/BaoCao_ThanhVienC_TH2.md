# Chương TH2 — Sai directory entry: phục hồi cluster đầu

**Phụ trách:** Thành viên C — Trần Hữu Tài (22120318). **Mã nguồn:** `case2.py`, được gọi từ `BaiLam.case2()`. Chương này dùng lại lõi FAT32 của Thành viên A.

**Minh chứng:** bộ mẫu FAT32 của giảng viên (có đáp án SHA-256, đạt 3/3 mục tiêu TH2) và ảnh nhóm `12345/fat32/case2.img` (ghép được ba entry, kiểm chứng định dạng độc lập; gói nhóm không có hash gốc để đối chiếu). Các số ở mục 5 lấy từ nhật ký thật khi chạy hai bộ này.

## 1. Chẩn đoán hư hỏng

TH2 làm sai cluster đầu của ba tập tin trong thư mục `DATA`, trong khi tên, kích thước, bảng FAT và nội dung vẫn còn nguyên. Mỗi short entry dài 32 byte; hai trường nhiều byte được đọc theo little-endian:

| Vị trí tính từ đầu entry E | Độ dài | Trường | Vai trò |
| --- | --- | --- | --- |
| `E + 0x14` | 2 byte | `DIR_FstClusHI` | 16 bit cao của cluster đầu |
| `E + 0x1A` | 2 byte | `DIR_FstClusLO` | 16 bit thấp của cluster đầu |
| `E + 0x1C` | 4 byte | `DIR_FileSize` | Kích thước thật, dùng tính số cluster và cắt dữ liệu |

`cluster_dau = (HI << 16) | LO`. Chương trình giữ nguyên giá trị thô để nhận ra cả lỗi khác 0, không tự sửa entry nguồn. Tên tập tin lấy từ `doc_thu_muc()` của lõi `fat32.py`, gồm LFN hợp lệ hoặc tên 8.3 có áp dụng cờ viết thường; đường dẫn giữ dạng `DATA/TEN.EXT`.

Một entry có dữ liệu bị nghi ngờ nếu cluster đầu ngoài phạm vi, trỏ vào cluster trống/thư mục, không phải đầu chuỗi nguyên vẹn, độ dài chuỗi khác `ceil(size / cluster_size)`, nội dung không khớp loại tập tin, hoặc có nhiều entry trỏ vào cùng cluster đầu. Việc nhận dạng không phụ thuộc số thứ tự hoặc tên cố định của tập tin mẫu.

Nhật ký lưu offset entry, offset HI/LO, giá trị đọc được, hexdump 32 byte và lý do nghi ngờ. Tập tin rỗng được xử lý riêng, không cần chuỗi dữ liệu.

## 2. Cơ sở lý thuyết và nguồn dư thừa

Directory entry chỉ giữ điểm bắt đầu. Bảng FAT giữ liên kết giữa các cluster, vì vậy khi con trỏ đầu bị sai nhưng FAT còn nguyên, chuỗi dữ liệu vẫn tồn tại. Một chuỗi mồ côi được cấp phát nhưng không được entry hợp lệ tham chiếu tới.

Chương trình đọc FAT một lần qua `doc_fat()` của lõi; các mục đã được áp mặt nạ `0x0FFFFFFF`. Đầu chuỗi là cluster đã cấp phát không có mục FAT nào trỏ tới nó. Theo chuỗi bằng `chuoi()`, chỉ giữ chuỗi kết thúc bằng EOC; loại chuỗi chạm cluster thư mục hoặc bị nối chéo. Thư mục gốc và mọi cluster của thư mục con được đánh dấu riêng, kể cả thư mục nhiều cluster.

Chuỗi một cluster vẫn là một ứng viên: chính mục FAT của cluster đó chứa EOC và không có cluster trước nó. Không yêu cầu một chuỗi phải có ít nhất một liên kết sang cluster khác.

Các entry hiện tại hợp lệ và không trùng con trỏ giữ chuỗi đang dùng. Những chuỗi còn lại được ghép với các entry nghi ngờ. Trong trường hợp nhiều entry cùng trỏ một chuỗi, các entry đó được đối chiếu lại cùng nhau để tránh chiếm nhầm dữ liệu.

## 3. Tiêu chí ghép và thuật toán

Với entry kích thước `S` và cluster có `C` byte, số cluster cần là `(S + C - 1) // C`. Đây là điều kiện bắt buộc. Khi đọc ứng viên, chương trình nối theo thứ tự FAT và cắt đúng `S` byte.

| Tiêu chí | Cách kiểm tra | Điểm |
| --- | --- | --- |
| Độ dài chuỗi | Bằng số cluster cần và đọc đủ `S` byte | 10, bắt buộc |
| JPEG | Đầu `FF D8 FF`, cuối đúng `S-2` là `FF D9` | 50 cho cả hai điều kiện, bắt buộc nếu đuôi JPG/JPEG |
| PNG | Đầu đủ 8 byte chữ ký, cuối là chunk IEND rỗng và CRC chuẩn | 50 cho cả hai điều kiện, bắt buộc nếu đuôi PNG |
| PDF | Đầu `%PDF-`, phần cuối trong 1024 byte kết thúc bằng `%%EOF` sau khi bỏ khoảng trắng/NUL cuối | 50 cho cả hai điều kiện, bắt buộc nếu đuôi PDF |
| TXT | Giải mã UTF-8, hoặc UTF-16 có BOM; chỉ có ký tự in được và tab/xuống dòng/form feed | 40, bắt buộc nếu đuôi TXT |
| Slack | Phần dư sau `S` trong cluster cuối toàn 0 | Thêm 1; không loại nếu khác 0 |

Với định dạng chưa hỗ trợ, chỉ có điểm độ dài và slack; không tuyên bố đã kiểm tra nội dung của chúng. Slack là dấu hiệu phụ, không phải bằng chứng chắc chắn.

Sau khi lập các cặp phù hợp, tìm phép ghép một-một có tổng điểm cao nhất bằng tìm kiếm nhánh-cận: xét entry ít ứng viên trước, không dùng lại một chuỗi cho hai entry. Không chọn tham lam từng cặp riêng rẽ. Nếu không có phép ghép đầy đủ hoặc có nhiều nghiệm tối ưu cùng điểm, chương trình ghi cảnh báo rồi dừng trước khi lưu tập tin.

```text
đọc BPB -> ThamSo; đọc FAT và mask 28 bit
duyệt cây bằng lõi fat32.py; thu tập tin và tập cluster thư mục
tìm các đầu chuỗi; loại chuỗi không EOC, thư mục và nối chéo
chẩn đoán từng entry; giữ ánh xạ đang phù hợp, gom entry nghi ngờ
ứng viên = các chuỗi còn lại sau khi loại chuỗi đang dùng hợp lệ
với mỗi entry nghi ngờ:
    lọc chuỗi theo số cluster, chữ ký và dấu kết thúc
    ghi tiêu chí, tính điểm từng cặp
tìm phép ghép một-một tốt nhất
nếu thiếu nghiệm hoặc mơ hồ: ghi cảnh báo và dừng
với từng tập tin:
    nối các cluster của chuỗi được chọn; cắt đúng size
    ghi quyết định cluster cũ/đúng, runs, offset và SHA-256
    lưu đúng đường dẫn qua out.luu()
```

FAT được quét tuyến tính. Chi phí ghép phụ thuộc số entry nghi ngờ và số cặp còn lại; bài toán TH2 thông thường chỉ có ba entry hỏng. Thuật toán không giả định dữ liệu liên tục; các chuỗi phân mảnh vẫn được đọc theo FAT.

## 4. Bảo toàn ảnh và ghi nhật ký

Chương trình chỉ mở ảnh nguồn qua `AnhDia` ở chế độ đọc. Cluster đúng được giữ trong ánh xạ bộ nhớ, không ghi vào directory entry trên ảnh. Dữ liệu phục hồi được lưu ở thư mục đầu ra; khung tạo `SHA256SUMS`.

Mỗi quyết định phục hồi có đường dẫn, cluster cũ/đúng, các run, kích thước, tiêu chí và điểm, offset entry, offset mục FAT của cluster đầu, offset dữ liệu đầu và SHA-256. Hash được tính từ nội dung vừa trích xuất; tính hash riêng lẻ không chứng minh phục hồi đúng, cần đối chiếu hash bản gốc bằng `selftest.py`.

## 5. Kết quả và minh chứng

### 5.1. Nguồn và cách kiểm chứng

- Bộ mẫu FAT32 của giảng viên (`mau/fat32/`): ảnh nguyên vẹn, ba ảnh tình huống và JSON đáp án; dùng để đối chiếu SHA-256 sau khi phục hồi. Chương trình phục hồi không đọc các JSON này.
- Ảnh nhóm `12345/fat32/case2.img`: không kèm ảnh nguyên vẹn hay đáp án; kết quả được kiểm chứng bằng định dạng tập tin.
- Ảnh đầu vào được băm SHA-256 trước và sau khi chạy để xác nhận không bị thay đổi.

### 5.2. Bộ mẫu công khai FAT32

`selftest.py` báo `--info`: cluster_size đúng, tập tin đúng 5/5; TH2: nội dung đúng 3/3, tên/đường dẫn đúng 3/3. Kiểm tra riêng toàn bộ đầu ra TH2 khớp SHA-256 5/5 tập tin với `case2.json`, gồm cả hai tập tin còn nguyên. JSON đáp án chỉ được dùng ở bước chấm sau phục hồi.

| Mục tiêu mẫu | Cluster cũ → phục hồi | Runs | Size | Đối chiếu SHA-256 gốc |
| --- | --- | --- | --- | --- |
| `DATA/J12.JPG` | 0 → 4 | `[[4,28]]` | 113319 | Khớp |
| `DATA/D44.PDF` | 0 → 113 | `[[113,27]]` | 110400 | Khớp |
| `DATA/V77.TXT` | 0 → 140 | `[[140,1]]` | 220 | Khớp |

Thời gian phục hồi dưới 1 giây (0,32 giây ở lần chạy ghi nhật ký). Trên `clean.img`, `--info` liệt kê đúng 5/5 tập tin và trích xuất khớp SHA-256 5/5.

### 5.3. Ảnh TH2 trong gói 12345

Ảnh dung lượng 512 MiB, cluster 4096 byte. Tham số đọc được: `bps=512`, `sc=8`, `sb=32`, `nf=2`, `sf=1024`. `FAT_offset = 32×512 = 0x4000`; `DataOffset = (32 + 2×1024)×512 = 0x104000`.

| Tập tin | Offset entry | HI / LO cũ | Cluster phục hồi | Runs | Size | Điểm |
| --- | --- | --- | --- | --- | --- | --- |
| `DATA/G81.JPG` | `0x105040` | 0 / 0 | 4 | `[[4,15]]` | 60452 | 61 |
| `DATA/U08.PNG` | `0x105060` | 0 / 0 | 19 | `[[19,47]]` | 190946 | 61 |
| `DATA/Z83.TXT` | `0x1050A0` | 0 / 0 | 114 | `[[114,1]]` | 268 | 51 |

Ví dụ với `G81.JPG`:

- HI tại `0x105040 + 0x14 = 0x105054`; LO tại `0x105040 + 0x1A = 0x10505A`. Hai trường bằng 0 nhưng `size=60452 > 0`, nên con trỏ hiện tại không hợp lệ.
- Cần `(60452 + 4096 - 1) // 4096 = 15` cluster. Chuỗi mồ côi bắt đầu tại 4 gồm cluster 4–18, kết thúc EOC.
- `FAT[4]` ở `0x4000 + 4×4 = 0x4010`; dữ liệu đầu ở `0x104000 + (4-2)×4096 = 0x106000`.
- EOI nằm ở byte `60450–60451` tính từ đầu nội dung; offset tuyệt đối bắt đầu EOI là `0x106000 + 60450 = 0x114C22`.
- Điểm 61 = 10 (độ dài) + 50 (chữ ký đầu/cuối) + 1 (slack toàn 0).

Minh chứng hex trên `12345/fat32/case2.img` (đọc trực tiếp từ ảnh, chỉ đọc; kiểm lại được bằng hex editor tại cùng offset):

```text
# Thư mục DATA (cluster 3): 0x104000 + (3 − 2) × 4096 = 0x105000, mỗi entry 32 byte
00105000  2E 20 20 20 20 20 20 20 20 20 20 10 00 00 F3 B4  .          .....
00105010  72 5D 72 5D 00 00 F3 B4 72 5D 03 00 00 00 00 00  r]r]....r]......
00105020  2E 2E 20 20 20 20 20 20 20 20 20 10 00 00 F3 B4  ..         .....
00105030  72 5D 72 5D 00 00 F3 B4 72 5D 00 00 00 00 00 00  r]r]....r]......
00105040  47 38 31 20 20 20 20 20 4A 50 47 20 00 00 28 94  G81     JPG ..(.
00105050  4F 5D 4F 5D 00 00 28 94 4F 5D 00 00 24 EC 00 00  O]O]..(.O]..$...
00105060  55 30 38 20 20 20 20 20 50 4E 47 20 00 00 E0 98  U08     PNG ....
00105070  4F 5D 4F 5D 00 00 E0 98 4F 5D 00 00 E2 E9 02 00  O]O]....O]......
00105080  57 36 35 20 20 20 20 20 50 44 46 20 00 00 09 9B  W65     PDF ....
00105090  4F 5D 4F 5D 00 00 09 9B 4F 5D 42 00 0C F2 02 00  O]O]....O]B.....
001050A0  5A 38 33 20 20 20 20 20 54 58 54 20 00 00 2D 9D  Z83     TXT ..-.
001050B0  4F 5D 4F 5D 00 00 2D 9D 4F 5D 00 00 0C 01 00 00  O]O]..-.O]......
001050C0  58 33 39 20 20 20 20 20 4A 50 47 20 00 00 57 96  X39     JPG ..W.
001050D0  4F 5D 4F 5D 00 00 57 96 4F 5D 73 00 50 E8 04 00  O]O]..W.O]s.P...
```

| Entry | HI (E + 0x14) | LO (E + 0x1A) | Size (E + 0x1C) | Nhận xét |
| --- | --- | --- | --- | --- |
| G81.JPG `0x105040` | `00 00` | `00 00` | `24 EC 00 00` = 60 452 | cluster 0 nhưng size > 0 → hỏng |
| U08.PNG `0x105060` | `00 00` | `00 00` | `E2 E9 02 00` = 190 946 | hỏng |
| W65.PDF `0x105080` | `00 00` | `42 00` = 66 | `0C F2 02 00` = 193 036 | còn đúng |
| Z83.TXT `0x1050A0` | `00 00` | `00 00` | `0C 01 00 00` = 268 | hỏng |
| X39.JPG `0x1050C0` | `00 00` | `73 00` = 115 | `50 E8 04 00` = 321 616 | còn đúng |

```text
# FAT#0 tại 0x4000; FAT[k] ở 0x4000 + 4k
00004010  05 00 00 00 06 00 00 00 07 00 00 00 08 00 00 00  ................   FAT[4] = 5 → chuỗi bắt đầu tại 4
00004040  11 00 00 00 12 00 00 00 FF FF FF 0F 14 00 00 00  ................   FAT[18] = EOC; FAT[19] = 20
000041C0  71 00 00 00 FF FF FF 0F FF FF FF 0F 74 00 00 00  q...........t...   FAT[113] = EOC; FAT[114] = EOC
# Đầu và cuối dữ liệu
00106000  FF D8 FF E0 00 10 4A 46 49 46 00 01 01 00 00 01  ......JFIF......   cluster 4: SOI của JPEG
00114C20  76 7F FF D9 00 00 00 00 00 00 00 00 00 00 00 00  v...............   EOI tại 0x114C22, sau đó slack = 0
00115000  89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52  .PNG........IHDR   cluster 19: chữ ký PNG
001439D2  43 F5 33 24 00 00 00 00 49 45 4E 44 AE 42 60 82  C.3$....IEND.B`.   cuối U08.PNG (size 190 946)
00174000  47 68 69 20 63 68 75 3A 20 6B 69 65 6D 20 74 72  Ghi chu: kiem tr   cluster 114: văn bản
```

Cluster 4, 19 và 114 đều đã cấp phát (FAT khác 0) nhưng không entry nào trỏ tới, vì cả ba entry hỏng đều ghi 0. Chuỗi 4 → … → 18 dài 15 cluster, chuỗi 19 → … dài 47, chuỗi 114 dài 1 cluster; khớp ⌈size / 4096⌉ của G81, U08, Z83.

SHA-256 tính từ kết quả phục hồi (chưa có hash bản gốc của gói 12345 để đối chiếu):

| Tập tin | SHA-256 |
| --- | --- |
| `G81.JPG` | `cfa15d9f23fed93d245facfc1691da3e2a034a4bd8f06e293e1a7fdc31fd0dab` |
| `U08.PNG` | `cf86799d897cd80501e2a799352ee0e357e1e7c17fc1950c6832ef5525d8de3c` |
| `Z83.TXT` | `e5e735764b39f6f155f146a32ab67401662902228d86b6e4e087d7534f424c15` |

Kiểm chứng độc lập sau phục hồi: PyMuPDF giải mã được JPEG 299×299 và PNG 252×252; mã kiểm chứng dùng `zlib` xác nhận CRC mọi chunk PNG và giải nén IDAT thành công; TXT giải mã UTF-8 đủ 268 byte. PyMuPDF chỉ được dùng bởi công cụ kiểm chứng bên ngoài, không được import hay gọi từ chương trình phục hồi.

Chương trình lưu đủ 5 tập tin (ba tập tin được ghép lại và hai tập tin còn nguyên), thời gian dưới 1 giây (0,32 giây ở lần chạy ghi nhật ký); ảnh nguồn không thay đổi. Nhật ký: `logs/case2.log.jsonl`; dữ liệu: `recovered/case2/`. Kiểm tra định dạng không thay thế phép đối chiếu SHA-256 với bản gốc.

### 5.4. Kiểm thử bổ sung

`tests/test_case2.py` gồm 11 bài kiểm thử trên volume tự tạo, bao phủ: cluster đầu sai khác 0, con trỏ hoán đổi, LFN, phần HI khác 0, chuỗi một cluster và phép ghép mơ hồ. Số liệu của các bài này không dùng làm minh chứng cho ảnh nhóm.

## 6. Hạn chế

Thuật toán áp dụng giả thiết TH2: BPB, FAT, thư mục và dữ liệu còn nguyên, chỉ cluster đầu của tập tin bị sai. Nếu cây thư mục hoặc FAT cũng hỏng, chương trình có thể từ chối. Không khôi phục entry đã xóa vì lõi `fat32.py` bỏ qua chúng.

Chữ ký và dấu kết thúc là bộ lọc, không xác minh CRC mọi chunk PNG, cấu trúc đối tượng PDF hay giải mã JPEG. TXT hiện hỗ trợ UTF-8 và UTF-16 có BOM; văn bản theo bảng mã khác có thể bị từ chối. Nếu hai nội dung cùng loại/kích thước cho điểm giống nhau, không đủ cơ sở khẳng định tên nào thuộc dữ liệu nào. Tương tự, hai con trỏ bị hoán đổi giữa các tập tin không thể phân biệt bằng tiêu chí hiện tại có thể không bị nhận ra; cần thêm thông tin hoặc bộ kiểm tra nội dung mạnh hơn.

Đã kiểm chứng bộ mẫu công khai và chạy ảnh 12345; chưa có ảnh ẩn hoặc hash gốc của ảnh 12345. Vì vậy kết quả trên ảnh nhóm mới được xác nhận bằng kiểm tra định dạng, chưa đối chiếu được SHA-256 với bản gốc.
