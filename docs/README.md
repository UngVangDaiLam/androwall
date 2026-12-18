# Hồ sơ dự án và bộ nhớ làm việc cho agent

Cập nhật: mốc **21/11/2026 = tuần 6/10** (theo xác nhận của người dùng); số liệu và tài liệu cập nhật đến **18/12/2026**.
Tuần hiện tại của lịch 10 tuần chưa được xác nhận lại sau mốc 21/11.

## Điểm vào ngắn nhất

Đọc [START_HERE](agent/START_HERE.md), sau đó mở đúng tài liệu theo nhiệm vụ.
Không nạp toàn bộ thư mục tài liệu hoặc mã nguồn vào mỗi phiên.

| Cần biết | Đọc |
|---|---|
| Trạng thái gần nhất, phiên bản, bằng chứng đã kiểm tra | [CURRENT_STATE](agent/CURRENT_STATE.md) |
| Chọn file cần đọc, lệnh chạy, cách cập nhật bộ nhớ | [WORKFLOWS](agent/WORKFLOWS.md) |
| Kiến trúc, hợp đồng JSON, điểm và trạng thái | [ARCHITECTURE](agent/ARCHITECTURE.md) |
| APK, bộ nhãn, chỉ số, dữ liệu còn thiếu | [DATA_AND_EVALUATION](agent/DATA_AND_EVALUATION.md) |
| Quy ước đã thống nhất, điều không được suy diễn | [DECISIONS](agent/DECISIONS.md) |
| Python, web, sandbox, lỗi từng gặp | [ENVIRONMENT](agent/ENVIRONMENT.md) |
| Git, commit đã đồng bộ, lịch sử các mốc | [HISTORY](agent/HISTORY.md) |
| Việc cần làm tiếp và điều kiện hoàn thành | [OPEN_TASKS](agent/OPEN_TASKS.md) |
| Toàn bộ 10 tuần | [Lộ trình tuần](weeks/README.md) |
| Phân việc hoàn thiện Tầng 1–3 (Lâm, người dùng, Claude) | [KE_HOACH_HOAN_THIEN_20261218](KE_HOACH_HOAN_THIEN_20261218.md) |
| Dữ liệu cần xin thêm từ máy Lâm | [YEU_CAU_DU_LIEU_BO_SUNG](YEU_CAU_DU_LIEU_BO_SUNG.md) |
| Bàn giao khi kết thúc một nhiệm vụ | [HANDOFF_TEMPLATE](agent/HANDOFF_TEMPLATE.md) |
| Công việc đang làm dở / checkpoint mới nhất | [HANDOFF_CURRENT](agent/HANDOFF_CURRENT.md) |

## Độ tin cậy và phạm vi

- Bộ nhớ này tổng hợp cuộc trao đổi, tài liệu sẵn có, Git và các đường dẫn được
  kiểm tra tại máy ngày 21/11/2026. Đây không phải lịch sử kiểm thử tự động mới.
- Tuần 1–5 được **sắp xếp lại theo giai đoạn công việc**. Không có đủ bằng chứng
  để gắn chính xác mọi commit hoặc cuộc trao đổi vào từng tuần học trước đây.
  Không dùng các trang tuần này thay cho nhật ký có ngày đã được giảng viên duyệt.
- Tuần 6 là hiện tại. Tuần 7–10 ghi **kế hoạch đề xuất**, chưa được nghiệm thu.
- Tài liệu cũ bên dưới giữ nguyên vai trò bằng chứng lịch sử. Khi khác nhau,
  xem ngày/phiên bản và tra mã đúng phần liên quan; không lấy kết luận cũ làm
  trạng thái hiện tại.

## Tài liệu chuyên sâu đã có

| Tài liệu | Ý nghĩa và giới hạn |
|---|---|
| [TANG_2_3_HOAN_THIEN](TANG_2_3_HOAN_THIEN.md) | Bàn giao bộ luật 2.0.0; nhiều nhận xét về Tầng 5 đã có cập nhật mới |
| [CAI_TIEN_2026_11_10](CAI_TIEN_2026_11_10.md) | Bộ đánh giá theo kỹ thuật, worker toàn pipeline, phiên bản 2.2.0 |
| [NGHIEM_THU_TANG_2_3](NGHIEM_THU_TANG_2_3.md) | Thiết kế và nghiệm thu 24 APK tổng hợp, không phải APK malware thực |
| [TICH_HOP_2026_11_11](TICH_HOP_2026_11_11.md) | Ghép với remote, hợp đồng họ B; mô tả trước lần lấy nhánh Tầng 5 mới |
| [TANG_5](TANG_5.md) | Hai trọng tài, ngưỡng đề xuất, họ A/B/C và phần chưa tích hợp |
| [tang5_so_lieu](tang5_so_lieu.md) | Số liệu lưu từ 139 mẫu; CSV nguồn chưa có trong checkout hiện tại |
| [TANG1_9LOP_20261211](TANG1_9LOP_20261211.md) | Model 9 lớp, dữ liệu, OOF/test, giới hạn |
| [TANG2_MAU_THAT_20261210](TANG2_MAU_THAT_20261210.md) | Tầng 2 trên 380 APK thật (luật 2.4.0) và thay đổi luật 2.5.0 chưa đo lại |
| [DEX_MOI_20261216](DEX_MOI_20261216.md) | DEX mồi né phân tích, huấn luyện lại Tầng 1 và triển khai 16/12 |
| [TANG4_AGENT_4GIB_20261215](TANG4_AGENT_4GIB_20261215.md) | Tầng 4: agent Ollama so với Monkey, hạ tầng VM 4 GiB |

Từ gốc repo, agent có thể đọc `docs/agent/START_HERE.md` bằng một lệnh.
Từ workspace ngoài repo, đường dẫn là `DACN/docs/agent/START_HERE.md`.
