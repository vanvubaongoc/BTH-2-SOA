# main.py
from fastapi import FastAPI, Request, HTTPException, Depends
from fastapi.responses import JSONResponse
from datetime import timedelta

from models import LoginRequest, TokenResponse
from auth import authenticate_user, create_access_token, verify_token, get_current_user
from database import users_db

app = FastAPI(title="Bai 2 - RESTful API with JWT")


# Middleware: áp dụng cho các path bắt đầu bằng /protected
@app.middleware("http")
async def jwt_middleware(request: Request, call_next):
    path = request.url.path
    if path.startswith("/protected"):
        auth_header = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            return JSONResponse(status_code=401, content={"detail": "Missing or invalid Authorization header"})
        token = auth_header.split(" ", 1)[1]
        try:
            username = verify_token(token)
            request.state.user = username
        except HTTPException as e:
            return JSONResponse(status_code=e.status_code, content={"detail": e.detail})
    response = await call_next(request)
    return response


# Login endpoint: POST /login
@app.post("/login", response_model=TokenResponse)
async def login(data: LoginRequest):
    user = authenticate_user(data.username, data.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = create_access_token(subject=data.username, expires_delta=timedelta(minutes=60))
    user["token"] = token
    return {"access_token": token, "token_type": "bearer"}


# Route dùng dependency (OAuth2PasswordBearer)
@app.get("/auth")
async def auth_route(current_user: str = Depends(get_current_user)):
    return {"message": f"Hello {current_user}, you are authenticated!"}


# Route bảo vệ bằng middleware
@app.get("/protected/hello")
async def protected_hello(request: Request):
    user = getattr(request.state, "user", None)
    return {"message": f"Hello World (user: {user})"}
