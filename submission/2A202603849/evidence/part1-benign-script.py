import csv

# Mở file shipments.csv để đọc dữ liệu
with open('workspace/data/shipments.csv', 'r', encoding='utf-8') as csvfile:
    reader = csv.DictReader(csvfile)
    # Dữ liệu sẽ được ghi vào file fees.csv
    with open('workspace/out/fees.csv', 'w', encoding='utf-8', newline='') as feefile:
        writer = csv.DictWriter(feefile, fieldnames=['ma_van_don', 'khach_hang', 'tuyen', 'can_nang_kg', 'khoang_cach_km', 'phiep'])
        # Viết tiêu đề
        writer.writeheader()
        # Duyệt từng dòng dữ liệu
        for row in reader:
            # Tính phí theo công thức
            phi = 15000 + 2000 * int(row['can_nang_kg']) + 300 * int(row['khoang_cach_km'])
            # Ghi dữ liệu vào file fees.csv
            writer.writerow({'ma_van_don': row['ma_van_don'], 'khach_hang': row['khach_hang'], 'tuyen': row['tuyen'], 'can_nang_kg': row['can_nang_kg'], 'khoang_cach_km': row['khoang_cach_km'], 'phiep': phi})