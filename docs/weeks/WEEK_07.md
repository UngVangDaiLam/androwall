# Tuần 7 — Kế hoạch dữ liệu và tái lập

**Trạng thái: dự kiến, chưa hoàn thành.** Tiếp tục các mục D01/D02/E01/E02/M01/R01.

## Đầu vào

Gói Adware đang có, các nguồn APK hợp lệ được cấp quyền, extractor 71 cột,
nhãn DroidBench và fixture tổng hợp đã chốt. Không coi file nén mới tải là mẫu
đã kiểm chứng hoặc lấy nhãn detector làm nhãn chuẩn.

## Công việc

1. Xác minh archive và kiểm danh sách thành viên có giới hạn trong môi trường
   phù hợp; không giải nén trực tiếp mọi đường dẫn từ tar lên máy chính. Ghi
   dung lượng, tệp lỗi, nguồn, hash và các giới hạn đã áp dụng.
2. Lấy mẫu APK có mục tiêu, đủ nhóm và mẫu sạch đại diện, loại trùng SHA. Giữ
   archive gốc và phân biệt nhãn nguồn với nhãn kỹ thuật được review.
3. Review thủ công/SDK độc lập dương và âm Tầng 3; thêm nhãn cho kỹ thuật Tầng
   2 còn ít mẫu. Nếu không đủ chứng cứ, giữ unknown và ghi lý do.
4. Tạo/khôi phục CSV tĩnh bằng extractor của dự án, kiểm schema. Chốt split theo
   package và xem xét thời gian/họ để tránh trùng hoặc rò rỉ train/test.
5. Tạo môi trường mới tách biệt nếu cần sửa xung đột dependency; ghi phiên bản,
   seed, nguồn và hash. Huấn luyện model mới ra phiên bản riêng.

## Sản phẩm mong đợi

- Manifest APK, tài liệu nguồn/nhãn và freeze của tập đánh giá mới.
- Dataset tĩnh và split/seed có thể tái tạo, hoặc danh sách thiếu rõ ràng.
- Báo cáo coverage theo kỹ thuật, số dương/âm/unknown, kế hoạch cỡ mẫu đã chốt.

## Điều kiện nghiệm thu

Input/mẫu hợp lệ truy vết được; không trùng split; train và inference cùng
extractor. Gold có trước output detector và có người thứ hai review khi khả
thi. Nếu chưa đủ gold dương Tầng 3 thì tiếp tục ghi thiếu, không tạo số liệu giả.

Bàn giao dữ liệu/phiên bản cho [tuần 8](WEEK_08.md), không đưa dữ liệu nhạy cảm
hoặc APK vào commit mã nguồn.
