# database.py
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Fake "User" table. Mật khẩu admin là "123456" đã được hash bằng bcrypt.
users_db = {
    "admin": {
        "id": 1,
        "username": "admin",
        # hash của "123456" (ví dụ). Bạn có thể tạo hash mới nếu muốn.
        "password": "123456",
        "token": None
    }
}
