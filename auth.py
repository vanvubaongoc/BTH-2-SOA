# auth.py
import base64
from datetime import datetime, timedelta
from typing import Optional

from jose import JWTError, jwt
from passlib.context import CryptContext
from fastapi import HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer

from database import users_db

# ====== Cấu hình ======
SECRET_KEY = "replace_with_a_strong_random_secret_string"  # thay khi production
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/login")


def decode_client_password(pw: str) -> str:
    """
    Nếu client gửi base64 (hoặc gửi thẳng), thử decode base64, nếu không decode được thì trả nguyên pw.
    """
    try:
        decoded = base64.b64decode(pw).decode("utf-8")
        # kiểm tra tính đọc được
        if decoded and all(32 <= ord(c) <= 126 for c in decoded):
            return decoded
    except Exception:
        pass
    return pw


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def get_user(username: str):
    return users_db.get(username)


def authenticate_user(username: str, password: str):
    user = get_user(username)
    if not user:
        return None
    plain_pw = decode_client_password(password)
    if not verify_password(plain_pw, user["password"]):
        return None
    return user


def create_access_token(subject: str, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = {"sub": subject}
    expire = datetime.utcnow() + (expires_delta if expires_delta else timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return token


def verify_token(token: str) -> str:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token payload")
        return username
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")


def get_current_user(token: str = Depends(oauth2_scheme)) -> str:
    return verify_token(token)
