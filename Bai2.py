import jwt
from datetime import datetime, timezone, timedelta

SECRET_KEY = "vjsólomdómleakvl744fob92jjf39m2x"
ALGORITHM = "HS256"


def create_access_token(data: dict, expires_minutes: int) -> str:
    data_encode = data.copy()

    expire = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)

    data_encode.update({"exp": expire})

    encoded_jwt = jwt.encode(data_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def decode_access_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise ValueError("Token đã hết hạn (Expired Token)!")
    except jwt.InvalidTokenError:
        raise ValueError("Token không hợp lệ hoặc chữ ký bị sai!")


if __name__ == "__main__":
    token = create_access_token(
        data={
            "sub": "student01@gmail.com",
            "user_id": 1,
            "role": "student",
        },
        expires_minutes=30,
    )

    print(token)
    print("\nKết quả giải mã hợp lệ:")
    print(decode_access_token(token))

"""
1. 3 phần của JWT:
- Header (Phần đầu): Chứa loại token và thuật toán ký
- Payload (Phần nội dung): Chứa thông tin như sub, user_id, role, exp...
- Signature (Chữ ký): Lấy mã hóa Base64 của Header + Payload, kết hợp với SECRET_KEY rồi băm qua thuật toán ký (HS256)

2. Payload chỉ được mã hóa dạng Base64URL, không phải mã hóa để che giấu dữ liệu.

3. Signature dùng để đảm bảo tính toàn vẹn và xác thực của Token.

4. Nếu người dùng tự sửa trường role trong Payload 
=> Khi gửi Token lên Server 
=> Xác thực thất bại, Token bị từ chối vì không có SECRET_KEY => không thể tạo lại Signature hợp lệ tương ứng với Payload mới.
"""
