from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from jose import JWTError, jwt
from pwdlib import PasswordHash
from pydantic import BaseModel, Field, field_validator


ROOT = Path(__file__).parent.resolve()
DATA_DIR = Path(os.getenv("DATA_DIR", ROOT / "data")).resolve()
BLOB_DIR = DATA_DIR / "objects"
CHUNK_DIR = DATA_DIR / "chunks"
DB_PATH = Path(os.getenv("DATABASE_PATH", DATA_DIR / "metadata.sqlite3")).resolve()
SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-insecure-key-change-before-deploy")
ALGORITHM = "HS256"
ACCESS_MINUTES = int(os.getenv("ACCESS_TOKEN_MINUTES", "15"))
REFRESH_DAYS = int(os.getenv("REFRESH_TOKEN_DAYS", "14"))
MAX_FILE_SIZE = int(os.getenv("MAX_FILE_SIZE", str(500 * 1024 * 1024)))
MAX_CHUNK_SIZE = 16 * 1024 * 1024
QUOTA_BYTES = int(os.getenv("QUOTA_BYTES", str(5 * 1024 * 1024 * 1024)))
ALLOWED_EXTENSIONS = {
    ".pdf", ".txt", ".md", ".csv", ".json", ".png", ".jpg", ".jpeg",
    ".gif", ".webp", ".svg", ".doc", ".docx", ".xls", ".xlsx", ".ppt",
    ".pptx", ".zip", ".mp3", ".mp4", ".mov", ".webm",
}
password_hasher = PasswordHash.recommended()
bearer = HTTPBearer(auto_error=False)
upload_lock = threading.RLock()
rate_lock = threading.Lock()
rate_buckets: dict[str, list[float]] = {}
idempotency_lock = threading.Lock()


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH, timeout=30, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 30000")
    return connection


def init_db() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    BLOB_DIR.mkdir(parents=True, exist_ok=True)
    CHUNK_DIR.mkdir(parents=True, exist_ok=True)
    with connect() as db:
        db.executescript("""
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS refresh_tokens (
            token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS files (
            id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id),
            name TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
            blob_key TEXT NOT NULL, content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
            folder TEXT NOT NULL DEFAULT '/', created_at TEXT NOT NULL,
            UNIQUE(owner_id, sha256, folder)
        );
        CREATE INDEX IF NOT EXISTS files_owner_created ON files(owner_id, created_at DESC);
        CREATE TABLE IF NOT EXISTS uploads (
            id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT,
            chunk_size INTEGER NOT NULL, chunk_count INTEGER NOT NULL,
            folder TEXT NOT NULL DEFAULT '/', created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS upload_chunks (
            upload_id TEXT NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
            part INTEGER NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
            PRIMARY KEY(upload_id, part)
        );
        CREATE TABLE IF NOT EXISTS shares (
            id TEXT PRIMARY KEY, file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE, expires_at TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, action TEXT NOT NULL,
            resource_id TEXT, details TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS idempotency (
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            key TEXT NOT NULL, response TEXT NOT NULL, created_at TEXT NOT NULL,
            PRIMARY KEY(user_id, key)
        );
        """)
        admin_email = os.getenv("ADMIN_EMAIL", "").strip().lower()
        admin_password = os.getenv("ADMIN_PASSWORD", "")
        if admin_email and admin_password and not db.execute(
            "SELECT 1 FROM users WHERE email = ?", (admin_email,)
        ).fetchone():
            db.execute(
                "INSERT INTO users VALUES (?, ?, ?, 'admin', ?)",
                (str(uuid.uuid4()), admin_email, password_hasher.hash(admin_password), now()),
            )


def audit(db: sqlite3.Connection, user_id: str | None, action: str,
          resource_id: str | None = None, details: dict | None = None) -> None:
    db.execute(
        "INSERT INTO audit_log(user_id, action, resource_id, details, created_at) VALUES (?, ?, ?, ?, ?)",
        (user_id, action, resource_id, json.dumps(details or {}), now()),
    )


def clean_name(name: str) -> str:
    name = Path(name.replace("\\", "/")).name.strip()
    if not name or name in {".", ".."} or len(name) > 255 or "\x00" in name:
        raise HTTPException(422, "Invalid file name")
    if Path(name).suffix.lower() not in ALLOWED_EXTENSIONS:
        raise HTTPException(415, "File type is not permitted")
    return name


def issue_access(user: sqlite3.Row) -> str:
    issued = datetime.now(timezone.utc)
    return jwt.encode(
        {"sub": user["id"], "role": user["role"], "iat": issued,
         "exp": issued + timedelta(minutes=ACCESS_MINUTES), "type": "access"},
        SECRET_KEY, algorithm=ALGORITHM,
    )


def store_refresh(db: sqlite3.Connection, user_id: str) -> str:
    token = secrets.token_urlsafe(48)
    db.execute(
        "INSERT INTO refresh_tokens(token_hash, user_id, expires_at) VALUES (?, ?, ?)",
        (hashlib.sha256(token.encode()).hexdigest(), user_id,
         (datetime.now(timezone.utc) + timedelta(days=REFRESH_DAYS)).isoformat()),
    )
    return token


def auth_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> dict:
    if not credentials:
        raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
    try:
        claims = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        if claims.get("type") != "access" or not claims.get("sub"):
            raise HTTPException(401, "Invalid access token")
    except JWTError as exc:
        raise HTTPException(401, "Invalid or expired access token") from exc
    with connect() as db:
        user = db.execute("SELECT id, email, role FROM users WHERE id = ?", (claims["sub"],)).fetchone()
    if not user:
        raise HTTPException(401, "Account no longer exists")
    return dict(user)


CurrentUser = Annotated[dict, Depends(auth_user)]


class Credentials(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=10, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        value = value.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("Enter a valid email address")
        return value


class UploadRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    size: int = Field(ge=1)
    sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    chunk_size: int = Field(default=8 * 1024 * 1024, ge=64 * 1024, le=MAX_CHUNK_SIZE)
    folder: str = Field(default="/", max_length=512)


class ShareRequest(BaseModel):
    expires_in_hours: int = Field(default=24, ge=1, le=168)


@asynccontextmanager
async def lifespan(_: FastAPI):
    if os.getenv("APP_ENV") == "production" and SECRET_KEY == "dev-only-insecure-key-change-before-deploy":
        raise RuntimeError("Set a strong SECRET_KEY before production startup")
    init_db()
    yield


app = FastAPI(title="SkySync Mini Cloud Storage", version="1.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


@app.middleware("http")
async def basic_rate_limit(request: Request, call_next):
    key = request.client.host if request.client else "unknown"
    current = time.monotonic()
    with rate_lock:
        recent = [stamp for stamp in rate_buckets.get(key, []) if current - stamp < 60]
        if len(recent) >= int(os.getenv("RATE_LIMIT_PER_MINUTE", "120")):
            return Response("Too many requests", status_code=429, headers={"Retry-After": "60"})
        recent.append(current)
        rate_buckets[key] = recent
    return await call_next(request)


@app.exception_handler(sqlite3.IntegrityError)
async def integrity_error_handler(_: Request, __: sqlite3.IntegrityError):
    return Response(content='{"detail":"Resource already exists or violates a constraint"}',
                    status_code=409, media_type="application/json")


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def home():
    return (ROOT / "static" / "index.html").read_text(encoding="utf-8")


@app.get("/health")
def health():
    with connect() as db:
        db.execute("SELECT 1").fetchone()
    return {"status": "ok"}


@app.post("/api/auth/register", status_code=201)
def register(body: Credentials):
    user_id = str(uuid.uuid4())
    try:
        with connect() as db:
            db.execute("INSERT INTO users(id,email,password_hash,created_at) VALUES (?,?,?,?)",
                       (user_id, body.email, password_hasher.hash(body.password), now()))
            audit(db, user_id, "register")
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "An account with that email already exists") from exc
    with connect() as db:
        user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        refresh = store_refresh(db, user_id)
    return {"access_token": issue_access(user), "refresh_token": refresh,
            "token_type": "bearer", "user": {"id": user_id, "email": body.email, "role": "user"}}


@app.post("/api/auth/login")
def login(body: Credentials):
    with connect() as db:
        user = db.execute("SELECT * FROM users WHERE email = ?", (body.email,)).fetchone()
        if not user or not password_hasher.verify(body.password, user["password_hash"]):
            raise HTTPException(401, "Email or password is incorrect")
        audit(db, user["id"], "login")
        refresh = store_refresh(db, user["id"])
    return {"access_token": issue_access(user), "refresh_token": refresh,
            "token_type": "bearer", "user": {"id": user["id"], "email": user["email"], "role": user["role"]}}


@app.post("/api/auth/refresh")
def refresh_tokens(refresh_token: str = Header(alias="X-Refresh-Token")):
    token_hash = hashlib.sha256(refresh_token.encode()).hexdigest()
    with connect() as db:
        row = db.execute("SELECT * FROM refresh_tokens WHERE token_hash = ? AND revoked = 0",
                         (token_hash,)).fetchone()
        if not row or datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
            raise HTTPException(401, "Refresh token is invalid or expired")
        db.execute("UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?", (token_hash,))
        user = db.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
        new_refresh = store_refresh(db, row["user_id"])
    return {"access_token": issue_access(user), "refresh_token": new_refresh, "token_type": "bearer"}


@app.post("/api/auth/logout", status_code=204)
def logout(user: CurrentUser, refresh_token: str = Header(alias="X-Refresh-Token")):
    token_hash = hashlib.sha256(refresh_token.encode()).hexdigest()
    with connect() as db:
        db.execute("UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ? AND user_id = ?",
                   (token_hash, user["id"]))
        audit(db, user["id"], "logout")
    return Response(status_code=204)


@app.get("/api/me")
def profile(user: CurrentUser):
    return user


@app.get("/api/files")
def list_files(user: CurrentUser, q: str = "", folder: str | None = None,
               sort: str = "created_at", order: str = "desc", limit: int = 50,
               offset: int = 0):
    if sort not in {"name", "size", "created_at"} or order not in {"asc", "desc"}:
        raise HTTPException(422, "Invalid sort field or order")
    if not 1 <= limit <= 100 or offset < 0:
        raise HTTPException(422, "limit must be 1-100 and offset must be non-negative")
    clauses, values = ["owner_id = ?"], [user["id"]]
    if q:
        clauses.append("name LIKE ? ESCAPE '\\'")
        values.append("%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    if folder is not None:
        clauses.append("folder = ?")
        values.append(folder)
    where = " AND ".join(clauses)
    with connect() as db:
        total = db.execute(f"SELECT COUNT(*) FROM files WHERE {where}", values).fetchone()[0]
        rows = db.execute(f"SELECT id,name,size,sha256,content_type,folder,created_at FROM files "
                          f"WHERE {where} ORDER BY {sort} {order} LIMIT ? OFFSET ?",
                          [*values, limit, offset]).fetchall()
        used = db.execute("SELECT COALESCE(SUM(size),0) FROM files WHERE owner_id = ?",
                          (user["id"],)).fetchone()[0]
    return {"items": [dict(row) for row in rows], "total": total,
            "limit": limit, "offset": offset, "storage_used": used, "storage_quota": QUOTA_BYTES}


@app.post("/api/uploads", status_code=201)
def create_upload(body: UploadRequest, user: CurrentUser,
                  idempotency_key: str | None = Header(default=None, alias="Idempotency-Key")):
    name = clean_name(body.name)
    if body.size > MAX_FILE_SIZE:
        raise HTTPException(413, "File exceeds the configured size limit")
    if body.folder and (not body.folder.startswith("/") or ".." in body.folder.split("/")):
        raise HTTPException(422, "Folder must be an absolute, traversal-free path")
    key = idempotency_key or ""
    if key and (len(key) > 128 or not re.fullmatch(r"[\w.-]+", key)):
        raise HTTPException(422, "Invalid Idempotency-Key")
    with idempotency_lock, connect() as db:
        if key:
            previous = db.execute("SELECT response FROM idempotency WHERE user_id = ? AND key = ?",
                                  (user["id"], key)).fetchone()
            if previous:
                return json.loads(previous["response"])
        upload_id = str(uuid.uuid4())
        count = (body.size + body.chunk_size - 1) // body.chunk_size
        db.execute("INSERT INTO uploads VALUES (?,?,?,?,?,?,?,?,?)",
                   (upload_id, user["id"], name, body.size, body.sha256.lower() if body.sha256 else None,
                    body.chunk_size, count, body.folder or "/", now()))
        result = {"upload_id": upload_id, "chunk_size": body.chunk_size, "chunk_count": count}
        audit(db, user["id"], "upload_started", upload_id, {"name": name, "size": body.size})
        if key:
            db.execute("INSERT INTO idempotency VALUES (?,?,?,?)",
                       (user["id"], key, json.dumps(result), now()))
    return result


@app.get("/api/uploads/{upload_id}")
def upload_status(upload_id: str, user: CurrentUser):
    with connect() as db:
        upload = db.execute("SELECT * FROM uploads WHERE id = ? AND user_id = ?",
                            (upload_id, user["id"])).fetchone()
        if not upload:
            raise HTTPException(404, "Upload not found")
        parts = [row["part"] for row in db.execute(
            "SELECT part FROM upload_chunks WHERE upload_id = ? ORDER BY part", (upload_id,))]
        return {"upload_id": upload_id, "chunk_size": upload["chunk_size"],
            "chunk_count": upload["chunk_count"], "uploaded_parts": parts}


@app.put("/api/uploads/{upload_id}/chunks/{part}")
async def put_chunk(upload_id: str, part: int, request: Request, user: CurrentUser,
                    x_chunk_sha256: str | None = Header(default=None)):
    with connect() as db:
        upload = db.execute("SELECT * FROM uploads WHERE id = ? AND user_id = ?",
                            (upload_id, user["id"])).fetchone()
    if not upload:
        raise HTTPException(404, "Upload not found")
    if not 0 <= part < upload["chunk_count"]:
        raise HTTPException(416, "Chunk index is outside this upload")
    expected_size = min(upload["chunk_size"], upload["size"] - part * upload["chunk_size"])
    payload = await request.body()
    if len(payload) != expected_size:
        raise HTTPException(422, f"Chunk must be exactly {expected_size} bytes")
    checksum = hashlib.sha256(payload).hexdigest()
    if x_chunk_sha256 and not secrets.compare_digest(checksum, x_chunk_sha256.lower()):
        raise HTTPException(422, "Chunk checksum does not match")
    path = CHUNK_DIR / f"{upload_id}-{part}.part"
    with upload_lock:
        with connect() as db:
            previous = db.execute("SELECT sha256,size FROM upload_chunks WHERE upload_id = ? AND part = ?",
                                  (upload_id, part)).fetchone()
            if previous:
                if previous["sha256"] != checksum or previous["size"] != len(payload):
                    raise HTTPException(409, "A different chunk already occupies this part")
                return {"part": part, "sha256": checksum, "already_uploaded": True}
            temporary = path.with_suffix(".tmp")
            temporary.write_bytes(payload)
            os.replace(temporary, path)
            db.execute("INSERT INTO upload_chunks VALUES (?,?,?,?)",
                       (upload_id, part, len(payload), checksum))
    return {"part": part, "sha256": checksum, "already_uploaded": False}


@app.post("/api/uploads/{upload_id}/complete", status_code=201)
def complete_upload(upload_id: str, user: CurrentUser):
    with upload_lock:
        with connect() as db:
            upload = db.execute("SELECT * FROM uploads WHERE id = ? AND user_id = ?",
                                (upload_id, user["id"])).fetchone()
            if not upload:
                raise HTTPException(404, "Upload not found")
            chunks = db.execute("SELECT part,size,sha256 FROM upload_chunks WHERE upload_id = ? ORDER BY part",
                                (upload_id,)).fetchall()
        if len(chunks) != upload["chunk_count"]:
            raise HTTPException(409, "Upload is incomplete", headers={"X-Missing-Parts": str(
                sorted(set(range(upload["chunk_count"])) - {chunk["part"] for chunk in chunks}))})
        assembled = CHUNK_DIR / f"{upload_id}.assembling"
        digest = hashlib.sha256()
        try:
            with assembled.open("wb") as destination:
                for chunk in chunks:
                    path = CHUNK_DIR / f"{upload_id}-{chunk['part']}.part"
                    data = path.read_bytes()
                    if len(data) != chunk["size"] or hashlib.sha256(data).hexdigest() != chunk["sha256"]:
                        raise HTTPException(422, "Stored upload chunk failed integrity verification")
                    digest.update(data)
                    destination.write(data)
            actual_hash = digest.hexdigest()
            if assembled.stat().st_size != upload["size"] or (
                upload["sha256"] and not secrets.compare_digest(actual_hash, upload["sha256"])
            ):
                raise HTTPException(422, "File size or SHA-256 checksum does not match")
            blob_key = actual_hash
            blob_path = BLOB_DIR / blob_key[:2] / blob_key
            blob_path.parent.mkdir(parents=True, exist_ok=True)
            if not blob_path.exists():
                os.replace(assembled, blob_path)
            with connect() as db:
                duplicate = db.execute("SELECT * FROM files WHERE owner_id = ? AND sha256 = ? AND folder = ?",
                                       (user["id"], actual_hash, upload["folder"])).fetchone()
                if duplicate:
                    result = {"file": dict(duplicate), "deduplicated": True}
                else:
                    used = db.execute("SELECT COALESCE(SUM(size),0) FROM files WHERE owner_id = ?",
                                      (user["id"],)).fetchone()[0]
                    if used + upload["size"] > QUOTA_BYTES:
                        raise HTTPException(413, "Storage quota exceeded")
                    file_id = str(uuid.uuid4())
                    db.execute("INSERT INTO files(id,owner_id,name,size,sha256,blob_key,folder,created_at) "
                               "VALUES (?,?,?,?,?,?,?,?)",
                               (file_id, user["id"], upload["name"], upload["size"], actual_hash,
                                blob_key, upload["folder"], now()))
                    file_row = db.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
                    result = {"file": dict(file_row), "deduplicated": blob_path.exists()}
                audit(db, user["id"], "upload_completed", result["file"]["id"],
                      {"sha256": actual_hash, "deduplicated": result["deduplicated"]})
                db.execute("DELETE FROM uploads WHERE id = ?", (upload_id,))
            for chunk in chunks:
                (CHUNK_DIR / f"{upload_id}-{chunk['part']}.part").unlink(missing_ok=True)
            return result
        finally:
            assembled.unlink(missing_ok=True)


@app.get("/api/files/{file_id}/download")
def download_file(file_id: str, user: CurrentUser):
    with connect() as db:
        file = db.execute("SELECT * FROM files WHERE id = ? AND owner_id = ?",
                          (file_id, user["id"])).fetchone()
        if not file:
            raise HTTPException(404, "File not found")
        audit(db, user["id"], "download", file_id)
    path = BLOB_DIR / file["blob_key"][:2] / file["blob_key"]
    if not path.is_file():
        raise HTTPException(503, "Stored object is temporarily unavailable")
    return FileResponse(path, filename=file["name"], media_type="application/octet-stream")


@app.delete("/api/files/{file_id}", status_code=204)
def delete_file(file_id: str, user: CurrentUser):
    with connect() as db:
        file = db.execute("SELECT * FROM files WHERE id = ? AND owner_id = ?",
                          (file_id, user["id"])).fetchone()
        if not file:
            raise HTTPException(404, "File not found")
        db.execute("DELETE FROM files WHERE id = ?", (file_id,))
        audit(db, user["id"], "delete", file_id, {"name": file["name"]})
        references = db.execute("SELECT COUNT(*) FROM files WHERE blob_key = ?",
                                (file["blob_key"],)).fetchone()[0]
    if references == 0:
        (BLOB_DIR / file["blob_key"][:2] / file["blob_key"]).unlink(missing_ok=True)
    return Response(status_code=204)


@app.post("/api/files/{file_id}/shares", status_code=201)
def create_share(file_id: str, body: ShareRequest, user: CurrentUser):
    token = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(hours=body.expires_in_hours)).isoformat()
    share_id = str(uuid.uuid4())
    with connect() as db:
        file = db.execute("SELECT id FROM files WHERE id = ? AND owner_id = ?",
                          (file_id, user["id"])).fetchone()
        if not file:
            raise HTTPException(404, "File not found")
        db.execute("INSERT INTO shares(id,file_id,token_hash,expires_at,created_at) VALUES (?,?,?,?,?)",
                   (share_id, file_id, hashlib.sha256(token.encode()).hexdigest(), expires, now()))
        audit(db, user["id"], "share_created", file_id, {"share_id": share_id, "expires_at": expires})
    return {"share_id": share_id, "url": f"/share/{token}", "expires_at": expires}


@app.delete("/api/shares/{share_id}", status_code=204)
def revoke_share(share_id: str, user: CurrentUser):
    with connect() as db:
        share = db.execute("SELECT s.id,s.file_id FROM shares s JOIN files f ON f.id=s.file_id "
                           "WHERE s.id=? AND f.owner_id=?", (share_id, user["id"])).fetchone()
        if not share:
            raise HTTPException(404, "Share link not found")
        db.execute("UPDATE shares SET revoked=1 WHERE id=?", (share_id,))
        audit(db, user["id"], "share_revoked", share["file_id"], {"share_id": share_id})
    return Response(status_code=204)


@app.get("/api/shares/{token}/download")
def download_shared(token: str):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with connect() as db:
        row = db.execute("SELECT f.*,s.id AS share_id,s.expires_at FROM shares s JOIN files f ON f.id=s.file_id "
                         "WHERE s.token_hash=? AND s.revoked=0", (token_hash,)).fetchone()
        if not row or datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
            raise HTTPException(404, "Share link is invalid, revoked, or expired")
        audit(db, row["owner_id"], "shared_download", row["id"], {"share_id": row["share_id"]})
    path = BLOB_DIR / row["blob_key"][:2] / row["blob_key"]
    if not path.is_file():
        raise HTTPException(503, "Stored object is temporarily unavailable")
    return FileResponse(path, filename=row["name"], media_type="application/octet-stream")


@app.get("/share/{token}", response_class=HTMLResponse, include_in_schema=False)
def shared_page(token: str):
    return (f'<main style="font:16px system-ui;max-width:620px;margin:12vh auto;padding:24px">'
            f'<h1>Shared file</h1><p>Your secure download is ready.</p>'
            f'<a href="/api/shares/{token}/download">Download file</a></main>')


@app.get("/api/admin/audit")
def admin_audit(user: CurrentUser, limit: int = 100, offset: int = 0):
    if user["role"] != "admin":
        raise HTTPException(403, "Administrator role required")
    if not 1 <= limit <= 500 or offset < 0:
        raise HTTPException(422, "Invalid pagination")
    with connect() as db:
        rows = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?",
                          (limit, offset)).fetchall()
    return {"items": [dict(row) for row in rows], "limit": limit, "offset": offset}
