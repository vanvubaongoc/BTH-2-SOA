# models.py
from pydantic import BaseModel

class LoginRequest(BaseModel):
    username: str
    password: str  # client có thể truyền base64; server sẽ thử decode

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
