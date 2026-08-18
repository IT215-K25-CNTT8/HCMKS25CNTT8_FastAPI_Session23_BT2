from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordBearer

app = FastAPI()

# ================== PHẦN 1: PHÁT HIỆN LỖI ==================
"""
1. Lỗi phân quyền trong require_admin():
   - Code sai:
        if current_user["role"] == "admin" or current_user["is_active"]:
   - Sai vì:
        user chỉ cần is_active=True cũng được phép xóa
   - Test:
        DELETE /admin/courses/1 (user-token)
        -> Expected: 403
        -> Actual: 200

2. Middleware bắt Authorization cho mọi request:
   - Code sai:
        if "authorization" not in request.headers:
            return 401
   - Sai vì:
        /health cũng bị yêu cầu token
   - Test:
        GET /health
        -> Expected: 200
        -> Actual: 401

3. Middleware chặn OPTIONS (CORS preflight):
   - Sai vì:
        request OPTIONS không có Authorization vẫn bị 401
   - Test:
        OPTIONS /courses
        -> Expected: 200 + CORS headers
        -> Actual: 401

4. CORS cấu hình sai:
   - Code:
        allow_origins=["*"]
   - Sai vì:
        cho phép mọi domain truy cập
   - Test:
        Origin: https://unknown-website.com
        -> Expected: không được phép
        -> Actual: vẫn được
"""

# ================== PHẦN 2: CODE ĐÃ SỬA ==================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://localhost:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

TOKENS = {
    "admin-token": {
        "username": "admin01",
        "role": "admin",
        "is_active": True,
    },
    "user-token": {
        "username": "student01",
        "role": "user",
        "is_active": True,
    },
    "locked-token": {
        "username": "locked01",
        "role": "user",
        "is_active": False,
    },
}


@app.middleware("http")
async def authentication_middleware(request: Request, call_next):
    #Cho phép OPTIONS (CORS preflight)
    if request.method == "OPTIONS":
        return await call_next(request)

    #Cho phép public endpoint
    if request.url.path == "/health":
        response = await call_next(request)
        response.headers["X-System-Name"] = "Learning Management System"
        return response

    #Chỉ kiểm tra Authorization với API cần bảo vệ
    if "authorization" not in request.headers:
        return JSONResponse(
            status_code=401,
            content={"detail": "Authorization header is required"},
        )

    response = await call_next(request)
    response.headers["X-System-Name"] = "Learning Management System"
    return response


def get_current_user(token: str = Depends(oauth2_scheme)):
    user = TOKENS.get(token)

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid token",
        )

    #Chặn user bị khóa
    if not user["is_active"]:
        raise HTTPException(
            status_code=403,
            detail="User is inactive",
        )

    return user


def require_admin(current_user: dict = Depends(get_current_user)):
    #Chỉ admin mới được phép
    if current_user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="Admin permission required",
        )
    return current_user


@app.get("/health")
def health_check():
    return {"status": "UP"}


@app.get("/courses")
def get_courses(current_user: dict = Depends(get_current_user)):
    return {
        "items": [
            {"id": 1, "name": "FastAPI Basic"},
            {"id": 2, "name": "FastAPI Security"},
        ]
    }


@app.delete("/admin/courses/{course_id}")
def delete_course(
    course_id: int,
    current_user: dict = Depends(require_admin),
):
    return {
        "message": f"Course {course_id} has been deleted",
        "deleted_by": current_user["username"],
    }