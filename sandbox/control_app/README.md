# App đối chứng Tầng 4

App Android lành tính, tự viết, có hành vi định trước. Dùng để đo xem Agent quan sát giao diện đúng đến đâu. App không xin quyền nào, không dùng mạng, không đọc dữ liệu người dùng, `allowBackup=false`.

## Ba biến thể

Cùng một mã nguồn, khác tên gói và màn hình mở đầu.

| Biến thể | Tên gói | Mục đích |
|---|---|---|
| `nav` | `com.androwall.control.nav` | Điều hướng 5 màn hình nội bộ |
| `popup` | `com.androwall.control.popup` | Menu dạng PopupWindow, đo một giới hạn đã biết của Agent |
| `canvas` | `com.androwall.control.canvas` | Màn hình vẽ tay, không có phần tử tương tác; chuẩn bị cho Monkey bổ sung (bước C) |

## Kết quả mong đợi

| Màn hình | Nút | Sau khi chạm |
|---|---|---|
| Home | `open_detail`, `open_options` | mở màn hình khác |
| Home | `open_report` | mở màn hình khác sau khoảng 4,5 giây (mô phỏng ca Settings cần 4,289 giây) |
| Home | `open_system` | sang app Cài đặt của Android |
| Detail | `favourite` | đổi trạng thái chọn |
| Detail | `refresh` | không đổi gì |
| Detail | `open_related` | mở màn hình Related |
| Related | `expand` | đổi nhãn nút |
| Options | `night_mode` | đổi trạng thái công tắc |
| Report | `report_period` | đổi nhãn nút |
| Các màn hình phụ | `home` | về Home |
| Popup | `menu` | hiện menu 2 mục |
| Canvas | chạm bất kỳ 3 lần | mở màn hình Detail |

Bảng máy đọc được nằm ở `expected.json`. Test kiểm tra tệp này khớp với mã nguồn.

## Build trên Windows

Cần JDK 21 và hai gói SDK của Google, giải nén vào một thư mục riêng. Không sửa PATH, không cài gì vào hệ thống.

| Gói | SHA-1 | Đối chiếu |
|---|---|---|
| `build-tools_r34-windows.zip` | `62cfde1b6fcc3ad12a4d2ba1b537e752768bfd47` | khớp metadata chính thức (`repository2-3.xml`) |
| `platform-33_r02.zip` | `eef99bd4617e80da85187a183eba356d787100d9` | tải từ `dl.google.com`, nhưng metadata hiện hành không còn liệt kê nên **không xác minh được** |

`platform-33` chỉ cung cấp `android.jar` để biên dịch. Nội dung của nó không nằm trong APK.

```powershell
.\venv\Scripts\python.exe -X utf8 sandbox\control_app\build.py --sdk reports\local\android-sdk --out reports\local\control_app
```

Kết quả gồm 3 APK, `control_apks.json` (SHA-256) và khóa ký thử nghiệm `control_test_key.p12`. Giữ lại tệp khóa: cùng khóa thì build lại ra đúng SHA-256 cũ. Mất khóa thì chỉ so được SHA-256 của APK chưa ký. Khóa này không dùng cho việc gì khác và không commit.

## SHA-256 bản ngày 17/12/2026

Build hai lần trên cùng máy (JDK 21.0.12.1, build-tools 34) ra kết quả giống hệt. Chưa thử trên máy khác.

| Biến thể | APK đã ký | APK chưa ký |
|---|---|---|
| nav | `3bb5976d90c682552e826268925dbba5767394c751b3dbcf5a82a1d06c6e1354` | `88b7a39368e4a38d40284f6b0543709a27d5cc4425b96c850d100ef4f6fe2396` |
| popup | `690c92017b01a7d73e78b3c80cd71425dd84320029129ab26c6c08cb7268d733` | `a943612e30eaeba8a5f2573ed2454c0b6d5a4ec0eec6abbd5b80fc4503c31743` |
| canvas | `91f4c3391882e909df5e7ed2645f3129db50f251fce0ce2e85364bdae351356d` | `1f3dbbb4f5e80138212df1d0a63769d045bb2e21c38e832fc78d1a0326e28f92` |

## Chấm kết quả

App ghi mỗi sự kiện vào Logcat với thẻ `AWControl`. Chỉ `grade.py` đọc các dòng này, sau khi Agent đã chạy xong. Agent chỉ thấy cây giao diện như với mọi app khác.

```powershell
.\venv\Scripts\python.exe -X utf8 sandbox\control_app\grade.py <goi-ket-qua.tar.gz>
```

- `mode`: `agent_only`, `agent_plus_monkey` hoặc `monkey_only`. Từ B6.9, log có mốc `AWMonkey: round_start/round_end`: cú chạm trong một đợt là của Monkey, ngoài đợt là của Agent. Thiếu mốc hoặc số đợt không khớp trace thì không chấm điểm cho Agent.
- `correct`, `wrong`: Agent báo đúng hoặc sai hiệu ứng của cú chạm. `not_observed`: Agent không kịp thấy kết quả, không tính là đúng.
- `paired=false`: số cú chạm Agent gửi khác số app nhận, nên không ghép cặp và không chấm.
- Các dòng `METRIC`: `screen_coverage` là số màn hình app đã hiện trên tổng số màn hình. `recognition` là số cú chạm Agent báo đúng trên số cú chạm có quan sát. `repeated_taps` là số cú chạm vào nút đã chạm trước đó trên cùng màn hình. `policy_backs` là số lần bộ luật bấm Back trong app; màn hình do Back mở ra không tính công cho cú chạm trước đó. `taps with a single allowed target` là số cú chạm khi Agent chỉ còn một nút được phép chọn, không dùng để khen mô hình. `explore_time` ghi riêng thời gian chạy thực tế (`actual`) và thời gian ngân sách (`budget`).
- Lặp chia ba loại theo log của app: `useful` là chuyển màn hình rồi gặp nút hoặc màn hình chưa thấy; `wasted` là không chuyển màn hình, hoặc đi vòng về chỗ cũ; `unclear` là lượt chạy kết thúc trước khi đủ bằng chứng.
- Bộ chấm chỉ chép lại kết luận của runner, không đặt tiêu chí PASS mới.

## Tổng hợp nhiều lượt

```powershell
.\venv\Scripts\python.exe -X utf8 sandbox\control_app\summarize.py <thu-muc-xuat> <goi-1.tar.gz> <goi-2.tar.gz>
```

`runs.csv` có mỗi lượt một dòng, kể cả lượt thất bại. `stats.csv` có trung bình, nhỏ nhất, lớn nhất và độ lệch chuẩn mẫu (chia cho n-1). Lượt không chấm được vẫn nằm trong `runs.csv` và cột `runs`, nhưng không tính vào trung bình. Dòng `CONFIG MISMATCH` báo model, thời lượng, Frida hoặc SHA-256 của APK khác nhau giữa các lượt. Seed phải giống nhau trong nhóm chỉ có Agent, và không được trùng trong nhóm có Monkey. `temperature` không có trong báo cáo của runner: nó là hằng số 0.2 trong `b65agent/models.py`, nên đối chiếu bằng SHA-256 của tệp đó.

## Giới hạn

- Mỗi màn hình phụ có nút Home. Điều này thuận lợi cho Agent hiện tại, vì Agent chưa có lệnh Back trong chính app. Kết quả tốt ở đây không suy ra được cho app thiếu nút quay lại.
- App đơn giản hơn app thật. Đây là phép kiểm tra chức năng, không phải số liệu độ bao phủ trên app thật.
