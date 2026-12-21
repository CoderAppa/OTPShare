import os
import io
import json
import zipfile
import secrets
import hashlib
import base64
import sqlite3
import asyncio
import mimetypes
from typing import List
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# --- Configuration ---
BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "encrypted_uploads"
DB_PATH = BASE_DIR / "otpshare.db"
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB total per transfer
EXPIRY_MINUTES = 10

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


# --- Database Setup ---
def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            otp_hash TEXT UNIQUE NOT NULL,
            original_name TEXT NOT NULL,
            content_type TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            file_manifest TEXT NOT NULL,
            storage_name TEXT NOT NULL,
            salt TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            transfer_type TEXT NOT NULL DEFAULT 'file',
            max_downloads INTEGER NOT NULL DEFAULT 1,
            download_count INTEGER NOT NULL DEFAULT 0
        )
    """)
    columns = {row[1] for row in conn.execute("PRAGMA table_info(files)")}
    if "transfer_type" not in columns:
        conn.execute("ALTER TABLE files ADD COLUMN transfer_type TEXT NOT NULL DEFAULT 'file'")
    if "max_downloads" not in columns:
        conn.execute("ALTER TABLE files ADD COLUMN max_downloads INTEGER NOT NULL DEFAULT 1")
    if "download_count" not in columns:
        conn.execute("ALTER TABLE files ADD COLUMN download_count INTEGER NOT NULL DEFAULT 0")
    conn.commit()
    conn.close()


# --- Crypto Helpers ---
def hash_otp(otp: str) -> str:
    return hashlib.sha256(otp.encode("utf-8")).hexdigest()


def derive_key(otp: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(otp.encode("utf-8")))


def delete_file_record(row_id: int, storage_name: str):
    file_path = UPLOAD_DIR / storage_name
    if file_path.exists():
        try:
            file_path.unlink()
        except OSError:
            pass
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM files WHERE id = ?", (row_id,))
    conn.commit()
    conn.close()


def validate_download_limit(max_downloads: int):
    if max_downloads < 0 or max_downloads > 2**63 - 1:
        raise HTTPException(status_code=400, detail="Download limit must be a non-negative integer.")


def retrieve_transfer(otp: str, transfer_type: str):
    cleanup_expired_files()
    conn = sqlite3.connect(DB_PATH, timeout=30)
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """
            SELECT id, original_name, content_type, storage_name, salt, max_downloads, download_count
            FROM files
            WHERE otp_hash = ? AND transfer_type = ?
            """,
            (hash_otp(otp), transfer_type),
        ).fetchone()

        if not row:
            conn.rollback()
            raise HTTPException(status_code=404, detail="Invalid or expired OTP.")

        row_id, original_name, content_type, storage_name, salt_b64, max_downloads, download_count = row
        if max_downloads and download_count >= max_downloads:
            conn.rollback()
            raise HTTPException(status_code=404, detail="This transfer has reached its download limit.")

        file_path = UPLOAD_DIR / storage_name
        if not file_path.exists():
            conn.rollback()
            delete_file_record(row_id, storage_name)
            raise HTTPException(status_code=404, detail="Transfer no longer exists on server.")

        try:
            salt = base64.b64decode(salt_b64)
            key = derive_key(otp, salt)
            decrypted_data = Fernet(key).decrypt(file_path.read_bytes())
        except InvalidToken:
            conn.rollback()
            raise HTTPException(status_code=403, detail="Decryption failed. Invalid OTP.")

        if transfer_type == "text":
            decrypted_data.decode("utf-8")

        download_count += 1
        conn.execute("UPDATE files SET download_count = ? WHERE id = ?", (download_count, row_id))
        conn.commit()

        remaining = max_downloads - download_count if max_downloads else None
        return row_id, original_name, content_type, storage_name, decrypted_data, max_downloads, remaining
    finally:
        conn.close()


def cleanup_expired_files():
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT id, storage_name FROM files WHERE expires_at <= ?", (now_iso,))
    expired = cursor.fetchall()
    conn.close()

    for row_id, storage_name in expired:
        delete_file_record(row_id, storage_name)


async def periodic_cleanup():
    while True:
        cleanup_expired_files()
        await asyncio.sleep(60)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    task = asyncio.create_task(periodic_cleanup())
    yield
    task.cancel()


app = FastAPI(title="OTPShare API", lifespan=lifespan)


class TextShareRequest(BaseModel):
    text: str
    max_downloads: int = Field(default=1, ge=0)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition", "X-File-Name", "X-File-Size", "X-Downloads-Remaining"],
)


@app.get("/")
def health_check():
    return {"status": "ok", "service": "OTPShare Backend (Multi-File Ready)"}


@app.post("/api/upload")
async def upload_files(files: List[UploadFile] = File(...), max_downloads: int = Form(1)):
    if not files:
        raise HTTPException(status_code=400, detail="No files provided.")
    validate_download_limit(max_downloads)

    total_size = 0
    read_files = []

    for f in files:
        content = await f.read()
        size = len(content)
        if size == 0:
            raise HTTPException(status_code=400, detail=f"File '{f.filename}' is empty.")
        total_size += size
        if total_size > MAX_FILE_SIZE:
            raise HTTPException(status_code=413, detail="Total upload size exceeds 50MB limit.")

        safe_name = os.path.basename(f.filename or "file")
        c_type = f.content_type or mimetypes.guess_type(safe_name)[0] or "application/octet-stream"
        read_files.append({"name": safe_name, "content_type": c_type, "size": size, "data": content})

    # If single file, keep as-is; if multiple files, bundle into a ZIP
    if len(read_files) == 1:
        payload_bytes = read_files[0]["data"]
        download_name = read_files[0]["name"]
        content_type = read_files[0]["content_type"]
    else:
        zip_buffer = io.BytesIO()
        seen_names = {}
        with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            for item in read_files:
                arcname = item["name"]
                # Prevent duplicate filenames inside the ZIP
                if arcname in seen_names:
                    seen_names[arcname] += 1
                    stem, ext = os.path.splitext(arcname)
                    arcname = f"{stem}_{seen_names[arcname]}{ext}"
                else:
                    seen_names[arcname] = 0
                zf.writestr(arcname, item["data"])

        payload_bytes = zip_buffer.getvalue()
        download_name = f"OTPShare_{len(read_files)}_files.zip"
        content_type = "application/zip"

    manifest = [{"name": item["name"], "size": item["size"], "content_type": item["content_type"]} for item in read_files]

    # Generate unique 6-digit OTP
    conn = sqlite3.connect(DB_PATH)
    otp = ""
    otp_hashed = ""
    for _ in range(10):
        candidate = f"{secrets.randbelow(900000) + 100000}"
        c_hash = hash_otp(candidate)
        exists = conn.execute("SELECT 1 FROM files WHERE otp_hash = ?", (c_hash,)).fetchone()
        if not exists:
            otp = candidate
            otp_hashed = c_hash
            break
    if not otp:
        conn.close()
        raise HTTPException(status_code=500, detail="Could not generate unique OTP. Try again.")

    # Encrypt payload with OTP-derived key
    salt = secrets.token_bytes(16)
    key = derive_key(otp, salt)
    encrypted_data = Fernet(key).encrypt(payload_bytes)

    storage_name = f"{secrets.token_hex(16)}.enc"
    (UPLOAD_DIR / storage_name).write_bytes(encrypted_data)

    expires_at = datetime.now(timezone.utc) + timedelta(minutes=EXPIRY_MINUTES)

    conn.execute(
        """
        INSERT INTO files (otp_hash, original_name, content_type, file_size, file_manifest, storage_name, salt, expires_at, max_downloads)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            otp_hashed,
            download_name,
            content_type,
            len(payload_bytes),
            json.dumps(manifest),
            storage_name,
            base64.b64encode(salt).decode("utf-8"),
            expires_at.isoformat(),
            max_downloads,
        ),
    )
    conn.commit()
    conn.close()

    return {
        "otp": otp,
        "filename": download_name,
        "file_count": len(read_files),
        "files": manifest,
        "size": len(payload_bytes),
        "max_downloads": max_downloads,
        "expires_at": expires_at.isoformat(),
        "expires_in_seconds": EXPIRY_MINUTES * 60,
    }


@app.post("/api/text")
def upload_text(request: TextShareRequest):
    text_bytes = request.text.encode("utf-8")
    if not request.text.strip():
        raise HTTPException(status_code=400, detail="Text cannot be empty.")
    if len(text_bytes) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="Text exceeds 50MB limit.")
    validate_download_limit(request.max_downloads)

    conn = sqlite3.connect(DB_PATH)
    otp = ""
    otp_hashed = ""
    for _ in range(10):
        candidate = f"{secrets.randbelow(900000) + 100000}"
        c_hash = hash_otp(candidate)
        exists = conn.execute("SELECT 1 FROM files WHERE otp_hash = ?", (c_hash,)).fetchone()
        if not exists:
            otp = candidate
            otp_hashed = c_hash
            break
    if not otp:
        conn.close()
        raise HTTPException(status_code=500, detail="Could not generate unique OTP. Try again.")

    salt = secrets.token_bytes(16)
    key = derive_key(otp, salt)
    encrypted_data = Fernet(key).encrypt(text_bytes)
    storage_name = f"{secrets.token_hex(16)}.enc"
    (UPLOAD_DIR / storage_name).write_bytes(encrypted_data)

    expires_at = datetime.now(timezone.utc) + timedelta(minutes=EXPIRY_MINUTES)
    conn.execute(
        """
        INSERT INTO files (
            otp_hash, original_name, content_type, file_size, file_manifest,
            storage_name, salt, expires_at, transfer_type, max_downloads
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            otp_hashed,
            "Shared text",
            "text/plain",
            len(text_bytes),
            "[]",
            storage_name,
            base64.b64encode(salt).decode("utf-8"),
            expires_at.isoformat(),
            "text",
            request.max_downloads,
        ),
    )
    conn.commit()
    conn.close()

    return {
        "otp": otp,
        "filename": "Shared text",
        "size": len(text_bytes),
        "max_downloads": request.max_downloads,
        "expires_at": expires_at.isoformat(),
        "expires_in_seconds": EXPIRY_MINUTES * 60,
    }


@app.get("/api/info/{otp}")
def get_file_info(otp: str):
    if not otp.isdigit() or len(otp) != 6:
        raise HTTPException(status_code=400, detail="OTP must be exactly 6 digits.")

    cleanup_expired_files()
    otp_hashed = hash_otp(otp)

    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        """
        SELECT id, original_name, content_type, file_size, file_manifest, expires_at,
               transfer_type, max_downloads, download_count
        FROM files WHERE otp_hash = ?
        """,
        (otp_hashed,),
    ).fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Invalid or expired OTP.")

    manifest = json.loads(row[4])
    return {
        "filename": row[1],
        "content_type": row[2],
        "size": row[3],
        "file_count": len(manifest),
        "files": manifest,
        "expires_at": row[5],
        "transfer_type": row[6],
        "max_downloads": row[7],
        "download_count": row[8],
    }


@app.get("/api/text/{otp}")
def get_shared_text(otp: str, background_tasks: BackgroundTasks):
    if not otp.isdigit() or len(otp) != 6:
        raise HTTPException(status_code=400, detail="OTP must be exactly 6 digits.")

    row_id, _, _, storage_name, payload, max_downloads, remaining = retrieve_transfer(otp, "text")
    if remaining == 0:
        background_tasks.add_task(delete_file_record, row_id, storage_name)
    return {
        "text": payload.decode("utf-8"),
        "max_downloads": max_downloads,
        "downloads_remaining": remaining,
    }


@app.get("/api/download/{otp}")
def download_file(otp: str, background_tasks: BackgroundTasks):
    if not otp.isdigit() or len(otp) != 6:
        raise HTTPException(status_code=400, detail="OTP must be exactly 6 digits.")

    row_id, original_name, content_type, storage_name, decrypted_data, _, remaining = retrieve_transfer(otp, "file")
    if remaining == 0:
        background_tasks.add_task(delete_file_record, row_id, storage_name)

    return Response(
        content=decrypted_data,
        media_type=content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{original_name}"',
            "X-File-Name": original_name,
            "X-Downloads-Remaining": str(remaining) if remaining is not None else "unlimited",
        },
    )

