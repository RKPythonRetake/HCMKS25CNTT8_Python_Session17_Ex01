raw_logs = []
processed_logs = []

def menu():
    print("""
        ============= SECURITY LOG ANALYZER =============
        1. Nhập và làm sạch dữ liệu Log thô
        2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)
        3. Mã hóa địa chỉ IP (Masking)
        4. Đóng hệ thống
        =================================================
        Chọn chức năng (1-4):
    """)

def import_log():
    print("--- NẠP DỮ LIỆU LOG ---")
    trash = "!@#~`$%^&*()_+=?/.>,<';:\\|[]"
    raw = input("Nhập chuỗi log thô (cách nhau bởi dấu ;): ")

    table = str.maketrans("", "", trash)
    cleaned = raw.translate(table)

    logs = [x.strip() for x in cleaned.split(";") if x.strip()]

    raw_logs.extend(logs)
    print(f"Đã làm sạch và lưu {len(logs)} dòng log vào hệ thống.")

def warning_filter():
    print("--- LỌC CẢNH BÁO ---")
    if not raw_logs:
        print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1")
        return

    global processed_logs
    processed_logs = [
        log for log in raw_logs
        if "error" in log.lower() or "critical" in log.lower()
    ]

    if not processed_logs:
        print("Không tìm thấy cảnh báo nguy hiểm nào.")
        return

    print(f"Tìm thấy {len(processed_logs)} cảnh báo nguy hiểm:")
    for log in processed_logs:
        print("-", log)

def mask_ip(ip):
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:2] + ["*", "*"])
    return ip

def ip_masking():
    print("--- MÃ HÓA IP ---")
    if not processed_logs:
        print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1")
        return

    masked_logs = []

    for log in processed_logs:
        words = log.split()
        new_words = []
        for w in words:
            if "." in w:
                new_words.append(mask_ip(w))
            else:
                new_words.append(w)
        masked_logs.append(" ".join(new_words))

    print("Báo cáo log an toàn:")
    for i, log in enumerate(masked_logs, 1):
        print(f"{i}. {log}")

while True:
    menu()
    choice = input("Chọn chức năng (1-4): ")

    if choice == "1":
        import_log()
    elif choice == "2":
        warning_filter()
    elif choice == "3":
        ip_masking()
    elif choice == "4":
        print("Hệ thống đã đóng.")
        break
    else:
        print("Lựa chọn không hợp lệ!")
