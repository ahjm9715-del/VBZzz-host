import atexit
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import zipfile
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static" if (BASE_DIR / "static" / "index.html").exists() else BASE_DIR
DATA_FILE = BASE_DIR / "runtime_state.json"
WORKSPACES_DIR = BASE_DIR / "workspaces"
WORKSPACES_DIR.mkdir(parents=True, exist_ok=True)

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
SESSION_SECRET = os.getenv("SESSION_SECRET", "").strip() or secrets.token_hex(32)
TELEGRAM_BOT_USERNAME = os.getenv("TELEGRAM_BOT_USERNAME", "VBZzzHostbot").strip()
ADMIN_TELEGRAM_ID = os.getenv("ADMIN_TELEGRAM_ID", "7071233939").strip()

COOKIE_NAME = "vbzzz_session"
SESSION_MAX_AGE = 60 * 60 * 24 * 7

# Safety limits for running customer code on the host container
MAX_CONCURRENT_PROCESSES = int(os.getenv("MAX_CONCURRENT_PROCESSES", "10"))
MAX_FILE_BYTES = int(os.getenv("MAX_FILE_BYTES", "0"))  # 0 = unlimited
MAX_LOG_LINES = 400
SECRET_ENV_BLOCKLIST = {
    "BOT_TOKEN",
    "SESSION_SECRET",
    "KHQR_API_KEY",
    "KHQR_WEBHOOK_SECRET",
    "ADMIN_TELEGRAM_ID",
    "RENDER_API_KEY",
    "DATABASE_URL",
}

app = FastAPI(title="VBZzz ANGKOR Hosting API + khqrpay.site")

if (BASE_DIR / "static").exists():
    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

DEFAULT_STATE: Dict[str, Any] = {
    "settings": {
        "brandTop": "VBZzz",
        "brandSub": "ANGKOR",
        "logoUrl": "",
        "announcement": "",
        "maintenance": False,
        "maintenanceMsg": "🚨 វេបសាយបានបិទជាបណ្ដោះអាសន្នហើយ មូលហេតុអ្នកគ្រប់គ្រងវេបសាយទាំងមូលកំពុងអាប់ដេតគ្រឿងបន្ថែម សូមរង់ចាំគាត់បើកវិញ",
        "abaEnabled": True,
        "khqrBaseUrl": os.getenv("KHQR_BASE_URL", "https://khqrpay.site").strip().rstrip("/"),
        "khqrApiKey": os.getenv("KHQR_API_KEY", "").strip(),
        "khqrWebhookSecret": os.getenv("KHQR_WEBHOOK_SECRET", "").strip(),
    },
    "pending_orders": {},
    "paid_orders": {},
    "users": {},
    "error_logs": [],
    "webhook_logs": [],
    "seen_deliveries": [],
}


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def now_hms() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


def load_store() -> Dict[str, Any]:
    if DATA_FILE.exists():
        try:
            data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                merged = json.loads(json.dumps(DEFAULT_STATE))
                if isinstance(data.get("settings"), dict):
                    merged["settings"].update(data["settings"])
                for k in ("pending_orders", "paid_orders", "users"):
                    if isinstance(data.get(k), dict):
                        merged[k] = data[k]
                for k in ("error_logs", "webhook_logs", "seen_deliveries"):
                    if isinstance(data.get(k), list):
                        merged[k] = data[k]
                return merged
        except Exception:
            pass
    return json.loads(json.dumps(DEFAULT_STATE))


store = load_store()


def save_store() -> None:
    try:
        store["error_logs"] = store["error_logs"][:100]
        store["webhook_logs"] = store["webhook_logs"][:100]
        store["seen_deliveries"] = store["seen_deliveries"][-500:]
        DATA_FILE.write_text(json.dumps(store, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


def log_error(tag: str, message: str) -> None:
    store["error_logs"].insert(0, f"{now_utc()} - [{tag}] {message}")
    save_store()


def get_khqr_config() -> Dict[str, Any]:
    s = store["settings"]
    base = (s.get("khqrBaseUrl") or os.getenv("KHQR_BASE_URL", "https://khqrpay.site")).strip().rstrip("/")
    api_key = (s.get("khqrApiKey") or os.getenv("KHQR_API_KEY", "")).strip()
    webhook_secret = (s.get("khqrWebhookSecret") or os.getenv("KHQR_WEBHOOK_SECRET", "")).strip()
    return {
        "enabled": bool(s.get("abaEnabled", True)),
        "base_url": base,
        "api_key": api_key,
        "webhook_secret": webhook_secret,
    }


def sign_session(payload: Dict[str, Any]) -> str:
    data = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")
    sig = hmac.new(SESSION_SECRET.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_session(token: str) -> Optional[Dict[str, Any]]:
    try:
        b64, sig = token.split(".", 1)
        expected = hmac.new(SESSION_SECRET.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def get_current_user(request: Request) -> Optional[Dict[str, Any]]:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    return verify_session(token)


def require_user(request: Request) -> Dict[str, Any]:
    user = get_current_user(request)
    if not user or not user.get("telegramId"):
        raise HTTPException(
            status_code=401,
            detail="សូម Login ជាមួយ Telegram ជាមុនសិន ដើម្បីគ្រប់គ្រង និងរត់កូដ!",
        )
    return user


def require_admin(request: Request) -> Dict[str, Any]:
    user = get_current_user(request)
    if not user or str(user.get("telegramId", "")) != ADMIN_TELEGRAM_ID:
        raise HTTPException(status_code=403, detail="Admin access restricted to configured Telegram ID.")
    return user


def verify_telegram_auth(data: Dict[str, Any], bot_token: str) -> bool:
    if not bot_token:
        return False
    received_hash = str(data.get("hash", "")).strip()
    if not received_hash:
        return False
    try:
        auth_date = int(data.get("auth_date", 0))
    except (TypeError, ValueError):
        return False
    if abs(int(time.time()) - auth_date) > 86400:
        return False

    check_items = []
    for key in sorted(data.keys()):
        if key == "hash":
            continue
        val = data[key]
        if val is None or val == "":
            continue
        check_items.append(f"{key}={val}")
    data_check_string = "\n".join(check_items)

    secret_key = hashlib.sha256(bot_token.encode("utf-8")).digest()
    calc_hash = hmac.new(secret_key, data_check_string.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(calc_hash, received_hash)


# =====================================================================
# Telegram Bot Notifications (Admin + Buyer)
# =====================================================================
def _send_telegram_sync(chat_id: str, text: str) -> None:
    token = (os.getenv("BOT_TOKEN", "") or BOT_TOKEN).strip()
    if not token or not chat_id:
        return
    try:
        with httpx.Client(timeout=10.0) as client:
            client.post(
                f"https://api.telegram.org/bot{token}/sendMessage",
                json={"chat_id": str(chat_id), "text": text, "disable_web_page_preview": True},
            )
    except Exception as exc:
        log_error("TG_NOTIFY", f"chat_id={chat_id} failed: {exc}")


def notify_telegram_users(buyer_id: str, text: str) -> None:
    recipients = []
    admin_id = (os.getenv("ADMIN_TELEGRAM_ID", "") or ADMIN_TELEGRAM_ID).strip()
    if admin_id:
        recipients.append(admin_id)
    if buyer_id and str(buyer_id).strip() and str(buyer_id).strip() != admin_id:
        recipients.append(str(buyer_id).strip())
    if not recipients:
        return

    def _worker() -> None:
        for cid in recipients:
            _send_telegram_sync(cid, text)

    threading.Thread(target=_worker, daemon=True).start()


def ensure_order_expiry(order: Dict[str, Any]) -> float:
    ts = order.get("expires_at_ts")
    if isinstance(ts, (int, float)) and ts > 0:
        return float(ts)
    try:
        months = max(1, int(order.get("months", 1) or 1))
    except (TypeError, ValueError):
        months = 1
    paid_ts = time.time()
    paid_at_str = str(order.get("paid_at", "")).strip()
    if paid_at_str:
        try:
            dt = datetime.strptime(paid_at_str.replace(" UTC", ""), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            paid_ts = dt.timestamp()
        except Exception:
            pass
    exp_ts = paid_ts + (months * 30 * 86400)
    order["expires_at_ts"] = exp_ts
    order["expires_at"] = datetime.fromtimestamp(exp_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return exp_ts


def _check_expiring_orders_once() -> int:
    now_ts = time.time()
    sent_count = 0
    changed = False
    for pid, order in list(store.get("paid_orders", {}).items()):
        if not isinstance(order, dict):
            continue
        exp_ts = ensure_order_expiry(order)
        remaining_sec = exp_ts - now_ts
        days_left = int((remaining_sec + 86399) // 86400) if remaining_sec > 0 else 0
        buyer_id = str(order.get("buyer_telegram_id", "")).strip()
        buyer_name = str(order.get("buyer_name", "")).strip()
        buyer_line = f"\n• អ្នកប្រើ: {buyer_name} ({buyer_id})" if (buyer_name or buyer_id) else ""
        srv_label = " · ".join(
            p for p in (str(order.get("server_name", "")).strip(), str(order.get("lang", "")).strip(), str(order.get("plan_name", "")).strip()) if p
        ) or "Hosting Server"

        if remaining_sec <= 0 and not order.get("notified_expired"):
            order["notified_expired"] = True
            changed = True
            sent_count += 1
            notify_telegram_users(
                buyer_id,
                f"⛔ Hosting បានផុតកំណត់ហើយ\n\n"
                f"• Server: {srv_label}\n"
                f"• Ref: {pid}{buyer_line}\n\n"
                f"សូមចូលទៅបន្តកញ្ចប់ (Renew) ដើម្បីបើកដំណើរការវិញ!",
            )
        elif 0 < days_left <= 15 and not order.get("notified_15d"):
            order["notified_15d"] = True
            changed = True
            sent_count += 1
            notify_telegram_users(
                buyer_id,
                f"⏳ ការជូនដំណឹងជិតផុតកំណត់ Hosting\n\n"
                f"• Server: {srv_label}\n"
                f"• នៅសល់: {days_left} ថ្ងៃ (ផុតកំណត់: {order.get('expires_at', '')})\n"
                f"• Ref: {pid}{buyer_line}\n\n"
                f"សូមបន្តកញ្ចប់ (Renew) ដើម្បីកុំឲ្យ Server បិទដំណើរការ!",
            )
    if changed:
        save_store()
    return sent_count


def _expiry_watcher_loop() -> None:
    time.sleep(15)
    while True:
        try:
            _check_expiring_orders_once()
        except Exception as exc:
            log_error("EXPIRY_WATCH", str(exc))
        time.sleep(3600)  # Check every 1 hour


def notify_order_paid(order: Dict[str, Any], payment_id: str) -> None:
    ensure_order_expiry(order)
    if order.get("tg_notified"):
        return
    order["tg_notified"] = True
    srv_label = " · ".join(
        p for p in (str(order.get("server_name", "")).strip(), str(order.get("lang", "")).strip(), str(order.get("plan_name", "")).strip()) if p
    ) or "Hosting Server"
    amount = order.get("amount", 0)
    try:
        amount_str = f"${float(amount):.2f}"
    except (TypeError, ValueError):
        amount_str = f"${amount}"
    buyer_id = str(order.get("buyer_telegram_id", "")).strip()
    buyer_name = str(order.get("buyer_name", "")).strip()
    buyer_line = f"\n• អ្នកទិញ: {buyer_name} ({buyer_id})" if (buyer_name or buyer_id) else ""
    msg = (
        f"🆕 ការបញ្ជាទិញថ្មី\n\n"
        f"• Servers: {srv_label}\n"
        f"• តម្លៃ: {amount_str}\n"
        f"• ស្ថានភាព: បានបង់ប្រាក់ជោគជ័យ (Ref: {payment_id}){buyer_line}\n\n"
        f"សូមអរគុណបងសម្រាប់ការទិញ ❤️‍🩹"
    )
    notify_telegram_users(buyer_id, msg)


# =====================================================================
# Real Code Runner & Isolated Per-User/Per-Server Workspaces
# =====================================================================
_PROCESSES: Dict[str, Dict[str, Any]] = {}
_PROC_LOCK = threading.Lock()
_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9_-]")


def _sanitize_id(raw: str, fallback: str = "default") -> str:
    cleaned = _SAFE_ID_RE.sub("", str(raw or "").strip())[:48]
    return cleaned or fallback


def _proc_key(owner_id: str, server_id: str) -> str:
    return f"{_sanitize_id(owner_id)}::{_sanitize_id(server_id)}"


def _workspace_root(owner_id: str, server_id: str) -> Path:
    root = (WORKSPACES_DIR / _sanitize_id(owner_id) / _sanitize_id(server_id)).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _safe_path(root: Path, rel_path: str) -> Path:
    rel = str(rel_path or "").strip().lstrip("/\\")
    if not rel:
        raise HTTPException(status_code=400, detail="File path is required.")
    target = (root / rel).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid file path.")
    return target


def _build_safe_env(workspace: Path) -> Dict[str, str]:
    env = {}
    for k, v in os.environ.items():
        if k in SECRET_ENV_BLOCKLIST:
            continue
        if any(tok in k.upper() for tok in ("TOKEN", "SECRET", "API_KEY", "PASSWORD", "PRIVATE_KEY")):
            continue
        env[k] = v
    env["PYTHONUNBUFFERED"] = "1"
    env["HOME"] = str(workspace)
    env["PORT"] = env.get("USER_APP_PORT", "8080")
    return env


def _append_proc_log(entry: Dict[str, Any], text: str) -> None:
    line = text.rstrip("\r\n")
    if not line:
        return
    entry["logs"].append(f"{now_hms()} - {line}")


def _terminate_proc(entry: Dict[str, Any]) -> None:
    proc = entry.get("proc")
    if not proc or proc.poll() is not None:
        entry["status"] = "offline"
        return
    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGTERM)
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            os.killpg(pgid, signal.SIGKILL)
            proc.wait(timeout=2)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    entry["installing"] = False
    entry["status"] = "offline"
    entry["exit_code"] = proc.poll()


def _cleanup_all_processes() -> None:
    with _PROC_LOCK:
        for entry in _PROCESSES.values():
            _terminate_proc(entry)


atexit.register(_cleanup_all_processes)


def _register_telegram_webhook_bg() -> None:
    time.sleep(3)
    token = (os.getenv("BOT_TOKEN", "") or BOT_TOKEN).strip()
    base = (os.getenv("RENDER_EXTERNAL_URL", "") or os.getenv("WEBHOOK_BASE_URL", "") or PUBLIC_WEB_URL).strip().rstrip("/")
    if not token or not base.startswith("https://"):
        return
    _bot_api_sync("setWebhook", {"url": f"{base}/api/telegram/webhook", "drop_pending_updates": False})


@app.on_event("startup")
def _start_expiry_watcher() -> None:
    threading.Thread(target=_expiry_watcher_loop, daemon=True).start()
    threading.Thread(target=_register_telegram_webhook_bg, daemon=True).start()


def _get_or_create_entry(key: str) -> Dict[str, Any]:
    with _PROC_LOCK:
        if key not in _PROCESSES:
            _PROCESSES[key] = {
                "proc": None,
                "logs": deque(maxlen=MAX_LOG_LINES),
                "status": "offline",
                "started_at": 0.0,
                "exit_code": None,
                "cmd": "",
                "lang": "",
                "pid": None,
            }
        entry = _PROCESSES[key]
        proc = entry.get("proc")
        if proc is not None and proc.poll() is not None and entry["status"] == "running":
            entry["status"] = "offline"
            entry["exit_code"] = proc.returncode
        return entry


def _active_process_count() -> int:
    count = 0
    for entry in _PROCESSES.values():
        proc = entry.get("proc")
        if proc is not None and proc.poll() is None:
            count += 1
    return count


def _resolve_command(lang: str, main_file: str, workspace: Path) -> List[str]:
    target = _safe_path(workspace, main_file)
    if not target.exists():
        raise HTTPException(
            status_code=400,
            detail=f"រកមិនឃើញឯកសារ '{main_file}' ទេ! សូមបង្កើត ឬ Upload ឯកសារក្នុងផ្ទាំង Files ជាមុនសិន។",
        )

    ext = target.suffix.lower()
    lang_l = (lang or "").strip().lower()
    rel_file = str(target.relative_to(workspace))

    if ext == ".py" or (not ext and "python" in lang_l):
        return [sys.executable or "python3", "-u", rel_file]

    if ext in (".js", ".mjs", ".cjs") or "node" in lang_l:
        node_bin = shutil.which("node")
        if not node_bin:
            raise HTTPException(status_code=501, detail="Node.js មិនទាន់ដំឡើងនៅលើម៉ាស៊ីន Server នេះទេ។")
        return [node_bin, rel_file]

    if ext == ".ts" or "bun" in lang_l:
        bun_bin = shutil.which("bun")
        if bun_bin:
            return [bun_bin, "run", rel_file]
        node_bin = shutil.which("node")
        if node_bin and ext in (".js", ".mjs"):
            return [node_bin, rel_file]
        raise HTTPException(status_code=501, detail="Bun មិនទាន់ដំឡើងនៅលើម៉ាស៊ីន Server នេះទេ។")

    if ext == ".jar":
        java_bin = shutil.which("java")
        if not java_bin:
            raise HTTPException(status_code=501, detail="Java មិនទាន់ដំឡើងនៅលើម៉ាស៊ីន Server នេះទេ។")
        return [java_bin, "-jar", rel_file]

    if ext == ".java":
        javac_bin = shutil.which("javac")
        java_bin = shutil.which("java")
        if not javac_bin or not java_bin:
            raise HTTPException(status_code=501, detail="Java / javac មិនទាន់ដំឡើងនៅលើម៉ាស៊ីន Server នេះទេ។")
        compile_res = subprocess.run(
            [javac_bin, rel_file],
            cwd=str(workspace),
            capture_output=True,
            text=True,
            timeout=30,
        )
        if compile_res.returncode != 0:
            err = (compile_res.stderr or compile_res.stdout or "Compile failed").strip()
            raise HTTPException(status_code=400, detail=f"Java compile error:\n{err[:600]}")
        cls_name = target.stem
        return [java_bin, cls_name]

    if ext == ".sh":
        sh_bin = shutil.which("bash") or shutil.which("sh") or "/bin/sh"
        return [sh_bin, rel_file]

    # Fallback: try Python for unknown text scripts
    raise HTTPException(
        status_code=400,
        detail=f"ប្រភេទឯកសារ '{ext or main_file}' មិនទាន់គាំទ្ររត់ផ្ទាល់ទេ (គាំទ្រ .py, .js, .ts, .java, .jar, .sh)។",
    )


def _list_workspace_files(root: Path) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    for p in sorted(root.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
        stat = p.stat()
        items.append({
            "name": p.name,
            "path": p.name,
            "type": "dir" if p.is_dir() else "file",
            "size": 0 if p.is_dir() else stat.st_size,
            "mode": oct(stat.st_mode & 0o777)[2:],
            "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M"),
        })
    return items


def _stream_reader(proc: subprocess.Popen, entry: Dict[str, Any]) -> None:
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            _append_proc_log(entry, line)
    except Exception:
        pass
    finally:
        code = proc.poll()
        if code is None:
            code = proc.wait()
        entry["exit_code"] = code
        if entry.get("proc") is proc:
            entry["status"] = "offline"
            _append_proc_log(entry, f"[VBZzz Daemon] Process exited with code {code}.")


def _serialize_status(entry: Dict[str, Any], root: Path) -> Dict[str, Any]:
    proc = entry.get("proc")
    is_installing = bool(entry.get("installing"))
    is_running = is_installing or (proc is not None and proc.poll() is None)
    entry["status"] = "running" if is_running else "offline"
    uptime = int(time.time() - entry["started_at"]) if is_running and entry["started_at"] else 0
    return {
        "ok": True,
        "status": entry["status"],
        "pid": proc.pid if is_running else None,
        "uptime_sec": max(0, uptime),
        "exit_code": entry.get("exit_code"),
        "cmd": entry.get("cmd", ""),
        "logs": list(entry["logs"]),
        "file_count": sum(1 for _ in root.iterdir()),
    }


@app.get("/api/servers/{server_id}/files")
def server_list_files(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    root = _workspace_root(user["telegramId"], server_id)
    return {"ok": True, "files": _list_workspace_files(root)}


@app.get("/api/servers/{server_id}/file")
def server_read_file(server_id: str, path: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    root = _workspace_root(user["telegramId"], server_id)
    target = _safe_path(root, path)
    if not target.exists() or target.is_dir():
        raise HTTPException(status_code=404, detail="File not found.")
    if target.stat().st_size > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File too large to open in text editor (max 5MB). You can still download or run it.")
    try:
        content = target.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="Binary file cannot be edited as text.")
    return {"ok": True, "path": path, "name": target.name, "content": content}


@app.post("/api/servers/{server_id}/file")
async def server_save_file(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    body = await request.json()
    path = str(body.get("path", "")).strip()
    content = str(body.get("content", ""))
    raw = content.encode("utf-8")
    if MAX_FILE_BYTES > 0 and len(raw) > MAX_FILE_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds configured size limit.")
    root = _workspace_root(user["telegramId"], server_id)
    target = _safe_path(root, path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    return {"ok": True, "name": target.name, "size": len(raw), "files": _list_workspace_files(root)}


@app.post("/api/servers/{server_id}/upload")
async def server_upload_file(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    body = await request.json()
    path = str(body.get("path") or body.get("name") or "").strip()
    content_b64 = str(body.get("content_b64", "")).strip()
    if not path or not content_b64:
        raise HTTPException(status_code=400, detail="Missing filename or file data.")
    try:
        raw = base64.b64decode(content_b64)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid base64 file data.")
    if MAX_FILE_BYTES > 0 and len(raw) > MAX_FILE_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds configured size limit.")
    root = _workspace_root(user["telegramId"], server_id)
    target = _safe_path(root, path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    return {"ok": True, "name": target.name, "size": len(raw), "files": _list_workspace_files(root)}


@app.post("/api/servers/{server_id}/mkdir")
async def server_mkdir(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    body = await request.json()
    path = str(body.get("path") or body.get("name") or "").strip()
    root = _workspace_root(user["telegramId"], server_id)
    target = _safe_path(root, path)
    target.mkdir(parents=True, exist_ok=True)
    return {"ok": True, "files": _list_workspace_files(root)}


@app.delete("/api/servers/{server_id}/file")
def server_delete_file(server_id: str, path: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    root = _workspace_root(user["telegramId"], server_id)
    target = _safe_path(root, path)
    if not target.exists():
        raise HTTPException(status_code=404, detail="File not found.")
    if target.is_dir():
        shutil.rmtree(target)
    else:
        target.unlink()
    return {"ok": True, "files": _list_workspace_files(root)}


@app.post("/api/servers/{server_id}/rename")
async def server_rename_file(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    body = await request.json()
    src_path = str(body.get("path", "")).strip()
    new_name = str(body.get("new_name", "")).strip()
    if not new_name:
        raise HTTPException(status_code=400, detail="New name is required.")
    root = _workspace_root(user["telegramId"], server_id)
    src = _safe_path(root, src_path)
    if not src.exists():
        raise HTTPException(status_code=404, detail="File not found.")
    dest_rel = str((Path(src_path).parent / new_name)).lstrip("./") if "/" in src_path else new_name
    dest = _safe_path(root, dest_rel)
    if dest.exists():
        raise HTTPException(status_code=400, detail=f"'{new_name}' មានរួចហើយ!")
    src.rename(dest)
    return {"ok": True, "files": _list_workspace_files(root)}


@app.post("/api/servers/{server_id}/move")
async def server_move_file(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    body = await request.json()
    src_path = str(body.get("path", "")).strip()
    dest_dir = str(body.get("dest_dir", "")).strip().lstrip("/\\")
    root = _workspace_root(user["telegramId"], server_id)
    src = _safe_path(root, src_path)
    if not src.exists():
        raise HTTPException(status_code=404, detail="File not found.")
    target_dir = root if not dest_dir else _safe_path(root, dest_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    dest = target_dir / src.name
    try:
        dest.resolve().relative_to(root)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid destination path.")
    shutil.move(str(src), str(dest))
    return {"ok": True, "files": _list_workspace_files(root)}


@app.post("/api/servers/{server_id}/chmod")
async def server_chmod_file(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    body = await request.json()
    path = str(body.get("path", "")).strip()
    mode_str = str(body.get("mode", "644")).strip()
    if not re.fullmatch(r"[0-7]{3,4}", mode_str):
        raise HTTPException(status_code=400, detail="សូមដាក់លេខ Permission ត្រឹមត្រូវ (ឧទាហរណ៍ 644 ឬ 755)។")
    root = _workspace_root(user["telegramId"], server_id)
    target = _safe_path(root, path)
    if not target.exists():
        raise HTTPException(status_code=404, detail="File not found.")
    os.chmod(target, int(mode_str, 8))
    return {"ok": True, "mode": mode_str, "files": _list_workspace_files(root)}


@app.post("/api/servers/{server_id}/copy")
async def server_copy_file(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    body = await request.json()
    path = str(body.get("path", "")).strip()
    root = _workspace_root(user["telegramId"], server_id)
    src = _safe_path(root, path)
    if not src.exists():
        raise HTTPException(status_code=404, detail="File not found.")
    stem = src.stem
    suffix = src.suffix
    copy_name = f"{stem}_copy{suffix}" if not src.is_dir() else f"{src.name}_copy"
    dest = src.parent / copy_name
    i = 2
    while dest.exists():
        copy_name = f"{stem}_copy{i}{suffix}" if not src.is_dir() else f"{src.name}_copy{i}"
        dest = src.parent / copy_name
        i += 1
    if src.is_dir():
        shutil.copytree(src, dest)
    else:
        shutil.copy2(src, dest)
    return {"ok": True, "name": dest.name, "files": _list_workspace_files(root)}


@app.post("/api/servers/{server_id}/archive")
async def server_archive_file(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    body = await request.json()
    path = str(body.get("path", "")).strip()
    root = _workspace_root(user["telegramId"], server_id)
    src = _safe_path(root, path)
    if not src.exists():
        raise HTTPException(status_code=404, detail="File not found.")

    # If the target is a .zip file, EXTRACT (unarchive) all contents safely!
    if src.is_file() and src.suffix.lower() == ".zip":
        extracted = 0
        try:
            with zipfile.ZipFile(src, "r") as zf:
                for member in zf.infolist():
                    member_name = member.filename.replace("\\", "/")
                    if not member_name or member_name.startswith("/") or ".." in Path(member_name).parts:
                        continue
                    dest = (root / member_name).resolve()
                    try:
                        dest.relative_to(root)
                    except ValueError:
                        continue
                    if member.is_dir():
                        dest.mkdir(parents=True, exist_ok=True)
                    else:
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        with zf.open(member, "r") as zsrc, open(dest, "wb") as zout:
                            shutil.copyfileobj(zsrc, zout)
                        extracted += 1
        except zipfile.BadZipFile:
            raise HTTPException(status_code=400, detail="ឯកសារ .zip នេះខូច ឬមិនត្រឹមត្រូវទេ!")
        return {"ok": True, "action": "unarchived", "extracted": extracted, "name": src.name, "files": _list_workspace_files(root)}

    # Otherwise, compress into a new .zip archive
    zip_name = f"{src.stem if src.is_file() else src.name}.zip"
    zip_path = src.parent / zip_name
    i = 2
    while zip_path.exists():
        zip_name = f"{src.stem if src.is_file() else src.name}_{i}.zip"
        zip_path = src.parent / zip_name
        i += 1
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        if src.is_dir():
            for file in src.rglob("*"):
                if file.is_file():
                    zf.write(file, arcname=str(file.relative_to(src.parent)))
        else:
            zf.write(src, arcname=src.name)
    return {"ok": True, "action": "archived", "name": zip_name, "files": _list_workspace_files(root)}


@app.get("/api/servers/{server_id}/download")
def server_download_file(server_id: str, path: str, request: Request) -> FileResponse:
    user = require_user(request)
    root = _workspace_root(user["telegramId"], server_id)
    target = _safe_path(root, path)
    if not target.exists() or target.is_dir():
        raise HTTPException(status_code=404, detail="File not found.")
    return FileResponse(str(target), filename=target.name, media_type="application/octet-stream")


def _install_dependencies_if_needed(
    root: Path,
    entry: Dict[str, Any],
    lang: str,
    req_file: str,
    extra_pkg: str,
    safe_env: Dict[str, str],
) -> bool:
    """Install requirements.txt / extra Python packages / package.json into workspace site-packages, streaming output to console logs."""
    lang_l = (lang or "").strip().lower()
    req_name = (req_file or "").strip() or ("requirements.txt" if "python" in lang_l else "package.json")
    extra_list = [p.strip() for p in (extra_pkg or "").split() if p.strip()]

    # Python dependencies (requirements.txt + extra packages)
    if "python" in lang_l or (root / "requirements.txt").exists() or req_name.endswith(".txt"):
        req_path = None
        for cand in (req_name, "requirements.txt"):
            if cand and (root / cand).exists() and (root / cand).is_file():
                req_path = root / cand
                break

        if not req_path and not extra_list:
            return True

        hash_parts = []
        if req_path:
            hash_parts.append(req_path.read_bytes().decode("utf-8", errors="ignore"))
        if extra_list:
            hash_parts.append("EXTRA:" + " ".join(extra_list))
        cur_hash = hashlib.sha256("\n".join(hash_parts).encode("utf-8")).hexdigest()
        hash_file = root / ".vbzzz_req_hash"
        site_dir = root / ".vbzzz_pkgs"

        if hash_file.exists() and hash_file.read_text(encoding="utf-8").strip() == cur_hash and site_dir.exists():
            _append_proc_log(entry, "[VBZzz Daemon] Libraries already installed (no changes in requirements.txt).")
            return True

        site_dir.mkdir(parents=True, exist_ok=True)
        py_bin = sys.executable or "python3"
        pip_cmd = [py_bin, "-m", "pip", "install", "--disable-pip-version-check", "--target", str(site_dir)]
        if req_path:
            _append_proc_log(entry, f"[VBZzz Daemon] Installing libraries from {req_path.name}...")
            pip_cmd.extend(["-r", str(req_path)])
        if extra_list:
            _append_proc_log(entry, f"[VBZzz Daemon] Installing extra packages: {' '.join(extra_list)}")
            pip_cmd.extend(extra_list)

        try:
            pip_proc = subprocess.Popen(
                pip_cmd,
                cwd=str(root),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                env=safe_env,
            )
            assert pip_proc.stdout is not None
            for line in pip_proc.stdout:
                _append_proc_log(entry, f"[pip] {line}")
            pip_code = pip_proc.wait()
            if pip_code == 0:
                hash_file.write_text(cur_hash, encoding="utf-8")
                _append_proc_log(entry, "[VBZzz Daemon] ✅ Libraries installed successfully!")
                return True
            else:
                _append_proc_log(entry, f"[ERROR] pip install exited with code {pip_code}.")
                return False
        except Exception as exc:
            _append_proc_log(entry, f"[ERROR] Failed to run pip install: {exc}")
            return False

    # Node.js dependencies (package.json)
    if ("node" in lang_l or "bun" in lang_l) and (root / "package.json").exists() and not (root / "node_modules").exists():
        npm_bin = shutil.which("npm")
        if npm_bin:
            _append_proc_log(entry, "[VBZzz Daemon] Installing npm packages from package.json...")
            try:
                npm_proc = subprocess.Popen(
                    [npm_bin, "install"],
                    cwd=str(root),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                    env=safe_env,
                )
                assert npm_proc.stdout is not None
                for line in npm_proc.stdout:
                    _append_proc_log(entry, f"[npm] {line}")
                rc = npm_proc.wait()
                if rc == 0:
                    _append_proc_log(entry, "[VBZzz Daemon] ✅ npm install completed!")
                else:
                    _append_proc_log(entry, f"[ERROR] npm install exited with code {rc}.")
                    return False
            except Exception as exc:
                _append_proc_log(entry, f"[ERROR] Failed to run npm install: {exc}")
                return False
    return True


def _start_server_internal(
    owner_id: str,
    server_id: str,
    lang: str,
    main_file: str,
    owner_name: str = "",
    server_name: str = "",
    is_restart: bool = False,
    req_file: str = "",
    extra_pkg: str = "",
) -> Dict[str, Any]:
    key = _proc_key(owner_id, server_id)
    root = _workspace_root(owner_id, server_id)
    entry = _get_or_create_entry(key)

    with _PROC_LOCK:
        old_proc = entry.get("proc")
        if old_proc is not None and old_proc.poll() is None:
            _terminate_proc(entry)
        if _active_process_count() >= MAX_CONCURRENT_PROCESSES:
            raise HTTPException(
                status_code=429,
                detail="Server កំពុងដំណើរការច្រើនពេក។ សូម Stop Server ចាស់មួយសិន!",
            )

    # Check main_file exists (give helpful list of existing files if missing)
    target_path = _safe_path(root, main_file)
    if not target_path.exists():
        existing = [p.name for p in sorted(root.iterdir()) if p.is_file() and not p.name.startswith(".vbzzz_")]
        hint = f" (ឯកសារដែលមាន: {', '.join(existing[:6])})" if existing else " (ថត Files ទទេ)"
        raise HTTPException(
            status_code=400,
            detail=f"រកមិនឃើញឯកសារ '{main_file}' ទេ!{hint} សូម Upload ឬកែឈ្មោះ MAIN / BOT FILE ក្នុងផ្ទាំង Startup។",
        )

    cmd = _resolve_command(lang, main_file, root)
    safe_env = _build_safe_env(root)
    site_dir = root / ".vbzzz_pkgs"
    safe_env["PYTHONPATH"] = str(site_dir) + (os.pathsep + safe_env["PYTHONPATH"] if safe_env.get("PYTHONPATH") else "")

    with _PROC_LOCK:
        entry["status"] = "running"
        entry["installing"] = True
        entry["started_at"] = time.time()
        entry["exit_code"] = None
        entry["cmd"] = " ".join(cmd)
        entry["lang"] = lang

    def _boot_worker() -> None:
        ok_deps = _install_dependencies_if_needed(root, entry, lang, req_file, extra_pkg, safe_env)
        if not ok_deps:
            _append_proc_log(entry, "[VBZzz Daemon] Aborting start because dependency installation failed.")
            with _PROC_LOCK:
                entry["installing"] = False
                entry["status"] = "offline"
            return

        _append_proc_log(entry, f"[VBZzz Daemon] Starting: {' '.join(cmd)}")
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(root),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.PIPE,
                text=True,
                bufsize=1,
                env=safe_env,
                start_new_session=True,
            )
        except Exception as exc:
            _append_proc_log(entry, f"[ERROR] Failed to start process: {exc}")
            with _PROC_LOCK:
                entry["installing"] = False
                entry["status"] = "offline"
            return

        with _PROC_LOCK:
            entry["installing"] = False
            entry["proc"] = proc
            entry["status"] = "running"
            entry["started_at"] = time.time()
            entry["exit_code"] = None
            entry["pid"] = proc.pid

        action_title = "🔄 Restart កូដលើ Server" if is_restart else "🚀 កំពុងរត់កូដថ្មី"
        srv_display = server_name.strip() or server_id
        user_display = f"{owner_name} ({owner_id})" if owner_name else str(owner_id)
        notify_telegram_users(
            str(owner_id),
            f"{action_title}\n\n"
            f"• Server: {srv_display}\n"
            f"• ឯកសារ: {main_file} ({lang})\n"
            f"• អ្នកប្រើ: {user_display}\n"
            f"• ស្ថានភាព: កំពុងដំណើរការ (PID: {proc.pid})",
        )

        _stream_reader(proc, entry)

    threading.Thread(target=_boot_worker, daemon=True).start()
    return _serialize_status(entry, root)


@app.post("/api/servers/{server_id}/start")
async def server_start(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    body = await request.json() if (await request.body()) else {}
    lang = str(body.get("lang", "Python")).strip()
    main_file = str(body.get("main_file", "main.py")).strip()
    server_name = str(body.get("server_name", "")).strip()
    req_file = str(body.get("req_file", "")).strip()
    extra_pkg = str(body.get("extra_pkg", "")).strip()
    return _start_server_internal(user["telegramId"], server_id, lang, main_file, owner_name=user.get("name", ""), server_name=server_name, is_restart=False, req_file=req_file, extra_pkg=extra_pkg)


@app.post("/api/servers/{server_id}/stop")
def server_stop(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    key = _proc_key(user["telegramId"], server_id)
    root = _workspace_root(user["telegramId"], server_id)
    entry = _get_or_create_entry(key)
    with _PROC_LOCK:
        _terminate_proc(entry)
    _append_proc_log(entry, "[VBZzz Daemon] Server stopped by user.")
    return _serialize_status(entry, root)


@app.post("/api/servers/{server_id}/restart")
async def server_restart(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    body = await request.json() if (await request.body()) else {}
    lang = str(body.get("lang", "Python")).strip()
    main_file = str(body.get("main_file", "main.py")).strip()
    server_name = str(body.get("server_name", "")).strip()
    key = _proc_key(user["telegramId"], server_id)
    entry = _get_or_create_entry(key)
    _append_proc_log(entry, "[VBZzz Daemon] Restarting server...")
    req_file = str(body.get("req_file", "")).strip()
    extra_pkg = str(body.get("extra_pkg", "")).strip()
    return _start_server_internal(user["telegramId"], server_id, lang, main_file, owner_name=user.get("name", ""), server_name=server_name, is_restart=True, req_file=req_file, extra_pkg=extra_pkg)


@app.post("/api/servers/{server_id}/stdin")
async def server_stdin(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    body = await request.json()
    text = str(body.get("input", ""))
    key = _proc_key(user["telegramId"], server_id)
    root = _workspace_root(user["telegramId"], server_id)
    entry = _get_or_create_entry(key)
    proc = entry.get("proc")
    if proc is None or proc.poll() is not None or proc.stdin is None:
        raise HTTPException(status_code=400, detail="Server is not running.")
    try:
        _append_proc_log(entry, f"> {text}")
        proc.stdin.write(text + "\n")
        proc.stdin.flush()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to send input: {exc}")
    return _serialize_status(entry, root)


@app.get("/api/servers/{server_id}/status")
def server_status(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    key = _proc_key(user["telegramId"], server_id)
    root = _workspace_root(user["telegramId"], server_id)
    entry = _get_or_create_entry(key)
    return _serialize_status(entry, root)


# =====================================================================
# Core Health & Frontend
# =====================================================================
@app.get("/api/public/status")
def public_status() -> Dict[str, Any]:
    s = store["settings"]
    return {
        "ok": True,
        "maintenance": bool(s.get("maintenance", False)),
        "maintenanceMsg": s.get("maintenanceMsg", "🚨 វេបសាយបានបិទជាបណ្ដោះអាសន្នហើយ មូលហេតុអ្នកគ្រប់គ្រងវេបសាយទាំងមូលកំពុងអាប់ដេតគ្រឿងបន្ថែម សូមរង់ចាំគាត់បើកវិញ"),
        "announcement": s.get("announcement", ""),
        "brandTop": s.get("brandTop", "VBZzz"),
        "brandSub": s.get("brandSub", "ANGKOR"),
        "logoUrl": s.get("logoUrl", ""),
    }


@app.get("/health")
def health() -> Dict[str, Any]:
    cfg = get_khqr_config()
    return {
        "ok": True,
        "service": "vbzzz-angkor",
        "bot_username": TELEGRAM_BOT_USERNAME,
        "admin_id_configured": bool(ADMIN_TELEGRAM_ID),
        "telegram_configured": bool(BOT_TOKEN),
        "khqr_configured": bool(cfg["api_key"]),
        "runtimes": {
            "python": bool(shutil.which("python3") or sys.executable),
            "node": bool(shutil.which("node")),
            "bun": bool(shutil.which("bun")),
            "java": bool(shutil.which("java") and shutil.which("javac")),
        },
        "active_servers": _active_process_count(),
    }


@app.get("/")
@app.get("/index.html")
def index() -> FileResponse:
    for candidate in (STATIC_DIR / "index.html", BASE_DIR / "index.html", BASE_DIR / "static" / "index.html"):
        if candidate.exists():
            return FileResponse(str(candidate), media_type="text/html")
    raise HTTPException(status_code=404, detail="index.html not found")


# --- Telegram Login ---
@app.post("/api/auth/telegram")
async def auth_telegram(request: Request) -> JSONResponse:
    if not BOT_TOKEN:
        raise HTTPException(status_code=503, detail="BOT_TOKEN is not set in Environment Variables.")

    body = await request.json()
    if not isinstance(body, dict) or not verify_telegram_auth(body, BOT_TOKEN):
        raise HTTPException(status_code=401, detail="Invalid Telegram signature.")

    first_name = str(body.get("first_name", "")).strip()
    last_name = str(body.get("last_name", "")).strip()
    username = str(body.get("username", "")).strip()
    full_name = " ".join(p for p in (first_name, last_name) if p) or username or "Telegram User"

    user = {
        "telegramId": str(body.get("id", "")),
        "name": full_name,
        "username": f"@{username}" if username else str(body.get("id", "")),
        "photo_url": str(body.get("photo_url", "")),
        "provider": "telegram",
        "exp": int(time.time()) + SESSION_MAX_AGE,
    }
    session_token = sign_session(user)
    is_https = request.headers.get("x-forwarded-proto", request.url.scheme) == "https"
    res = JSONResponse({"ok": True, "user": {k: v for k, v in user.items() if k != "exp"}})
    res.set_cookie(
        key=COOKIE_NAME,
        value=session_token,
        max_age=SESSION_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=is_https,
    )
    return res


def _hash_password(password: str, salt: Optional[str] = None) -> str:
    s = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), s.encode("utf-8"), 100_000)
    return f"{s}${dk.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, hex_dk = stored_hash.split("$", 1)
        calc = _hash_password(password, salt)
        return hmac.compare_digest(calc, stored_hash)
    except Exception:
        return False


def _issue_session_response(request: Request, user_payload: Dict[str, Any]) -> JSONResponse:
    token_data = {**user_payload, "exp": int(time.time()) + SESSION_MAX_AGE}
    session_token = sign_session(token_data)
    is_https = request.headers.get("x-forwarded-proto", request.url.scheme) == "https"
    res = JSONResponse({"ok": True, "user": user_payload})
    res.set_cookie(
        key=COOKIE_NAME,
        value=session_token,
        max_age=SESSION_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=is_https,
    )
    return res


@app.post("/api/auth/register")
async def auth_register(request: Request) -> JSONResponse:
    body = await request.json()
    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))
    name = str(body.get("name", "")).strip() or (email.split("@")[0] if "@" in email else "User")

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise HTTPException(status_code=400, detail="សូមបញ្ចូល Email ឲ្យបានត្រឹមត្រូវ។")
    if len(password) < 6:
        raise HTTPException(status_code=400, detail="Password ត្រូវមានយ៉ាងតិច 6 តួអក្សរ។")

    users = store.setdefault("users", {})
    if email in users:
        raise HTTPException(status_code=409, detail="Email នេះបានចុះឈ្មោះរួចហើយ! សូមចុច Sign In។")

    uid = "email_" + hashlib.sha256(email.encode("utf-8")).hexdigest()[:12]
    users[email] = {
        "id": uid,
        "email": email,
        "name": name[:40],
        "password_hash": _hash_password(password),
        "created_at": now_utc(),
    }
    save_store()

    user_payload = {
        "telegramId": uid,
        "name": name[:40],
        "email": email,
        "username": email,
        "photo_url": "",
        "provider": "email",
    }
    return _issue_session_response(request, user_payload)


@app.post("/api/auth/login")
async def auth_login(request: Request) -> JSONResponse:
    body = await request.json()
    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))

    users = store.setdefault("users", {})
    record = users.get(email)
    if not record or not _verify_password(password, str(record.get("password_hash", ""))):
        raise HTTPException(status_code=401, detail="Email ឬ Password មិនត្រឹមត្រូវទេ!")

    user_payload = {
        "telegramId": record["id"],
        "name": record.get("name") or email.split("@")[0],
        "email": email,
        "username": email,
        "photo_url": "",
        "provider": "email",
    }
    return _issue_session_response(request, user_payload)


@app.get("/api/auth/me")
def auth_me(request: Request) -> Dict[str, Any]:
    user = get_current_user(request)
    if not user:
        return {"ok": False, "user": None}
    return {"ok": True, "user": {k: v for k, v in user.items() if k != "exp"}}


@app.post("/api/auth/logout")
def auth_logout() -> JSONResponse:
    res = JSONResponse({"ok": True})
    res.delete_cookie(COOKIE_NAME)
    return res


# --- khqrpay.site ABA PayWay API ---
@app.post("/api/payments/aba/create")
async def create_aba_payment(request: Request) -> JSONResponse:
    cfg = get_khqr_config()
    if not cfg["enabled"]:
        return JSONResponse({"ok": False, "error": "aba_disabled", "msg": "ABA KHQR is disabled by Admin."}, status_code=403)
    if not cfg["api_key"]:
        msg = "KHQR_API_KEY is missing. Set it in Admin Settings or Render Environment Variables."
        log_error("ABA_CREATE", msg)
        return JSONResponse({"ok": False, "error": "missing_api_key", "msg": msg}, status_code=503)

    body = await request.json()
    try:
        amount = float(body.get("amount", 0))
    except (TypeError, ValueError):
        return JSONResponse({"ok": False, "error": "invalid_amount", "msg": "Invalid amount."}, status_code=400)
    if amount < 0.01 or amount > 10000:
        return JSONResponse({"ok": False, "error": "invalid_amount", "msg": "Amount must be between 0.01 and 10000."}, status_code=400)

    url = f"{cfg['base_url']}/api/v1/aba/create"
    headers = {"Authorization": f"Bearer {cfg['api_key']}", "Content-Type": "application/json"}
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            r = await client.post(url, headers=headers, json={"amount": round(amount, 2)})
            data = r.json()
    except Exception as exc:
        log_error("ABA_CREATE", f"Request failed: {exc}")
        return JSONResponse({"ok": False, "error": "network_error", "msg": str(exc)}, status_code=502)

    if r.status_code >= 400 or data.get("ok") is False:
        err_msg = data.get("msg") or data.get("error") or f"HTTP {r.status_code}"
        log_error("ABA_CREATE", f"{data.get('error', 'error')}: {err_msg}")
        return JSONResponse({"ok": False, "error": data.get("error", "create_failed"), "msg": err_msg, "raw": data}, status_code=r.status_code if r.status_code >= 400 else 400)

    payment_obj = data.get("payment") if isinstance(data.get("payment"), dict) else data
    pid = str(payment_obj.get("id") or data.get("id") or "")
    buyer = get_current_user(request) or {}
    if pid:
        store["pending_orders"][pid] = {
            "id": pid,
            "amount": round(amount, 2),
            "server_name": str(body.get("server_name", "")),
            "lang": str(body.get("lang", "")),
            "plan_name": str(body.get("plan_name", "")),
            "months": int(body.get("months", 1)),
            "buyer_telegram_id": str(buyer.get("telegramId", "")),
            "buyer_name": str(buyer.get("name", "")),
            "created_at": now_utc(),
        }
        save_store()

    return JSONResponse({
        "ok": True,
        "id": pid,
        "status": payment_obj.get("status", "Pending"),
        "amount": payment_obj.get("amount", round(amount, 2)),
        "qr_image": payment_obj.get("qr_image") or data.get("qr_image", ""),
        "checkout_url": payment_obj.get("checkout_url") or data.get("checkout_url", ""),
        "aba_deeplink": payment_obj.get("aba_deeplink") or data.get("aba_deeplink", ""),
        "expires_at": payment_obj.get("expires_at") or data.get("expires_at", ""),
    })


@app.get("/api/payments/check")
async def check_payment(id: str) -> JSONResponse:
    cfg = get_khqr_config()
    if not cfg["api_key"]:
        return JSONResponse({"ok": False, "error": "missing_api_key", "msg": "KHQR_API_KEY not configured."}, status_code=503)

    url = f"{cfg['base_url']}/api/v1/payment"
    headers = {"Authorization": f"Bearer {cfg['api_key']}"}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.get(url, headers=headers, params={"id": id})
            data = r.json()
    except Exception as exc:
        log_error("CHECK_PAYMENT", f"id={id} failed: {exc}")
        return JSONResponse({"ok": False, "error": "network_error", "msg": str(exc)}, status_code=502)

    if r.status_code >= 400 or data.get("ok") is False:
        log_error("CHECK_PAYMENT", f"id={id} error={data.get('error')} msg={data.get('msg')}")
        return JSONResponse(data, status_code=r.status_code if r.status_code >= 400 else 400)

    payment = data.get("payment") if isinstance(data.get("payment"), dict) else data
    if str(payment.get("status", "")).lower() == "paid" and id in store["pending_orders"]:
        paid_order = {**store["pending_orders"].pop(id), "paid_at": now_utc()}
        store["paid_orders"][id] = paid_order
        notify_order_paid(paid_order, id)
        save_store()

    return JSONResponse(data)


@app.get("/api/payments/recent")
async def recent_payments(request: Request) -> JSONResponse:
    require_admin(request)
    cfg = get_khqr_config()
    if not cfg["api_key"]:
        return JSONResponse({"ok": False, "error": "missing_api_key"}, status_code=503)
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.get(f"{cfg['base_url']}/api/v1/payments", headers={"Authorization": f"Bearer {cfg['api_key']}"})
        return JSONResponse(r.json(), status_code=r.status_code)


@app.get("/api/payments/health")
async def khqr_health() -> JSONResponse:
    cfg = get_khqr_config()
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(f"{cfg['base_url']}/health")
            return JSONResponse({"ok": r.status_code == 200, "khqr_status": r.status_code, "body": r.json()})
    except Exception as exc:
        log_error("KHQR_HEALTH", str(exc))
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=502)


@app.post("/api/webhook/khqrpay")
async def khqrpay_webhook(request: Request) -> JSONResponse:
    raw_body = await request.body()
    delivery_id = request.headers.get("X-Webhook-Delivery", "")
    signature = request.headers.get("X-Webhook-Signature", "")
    cfg = get_khqr_config()

    sig_status = "UNVERIFIED"
    if cfg["webhook_secret"]:
        expected = "sha256=" + hmac.new(cfg["webhook_secret"].encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            store["webhook_logs"].insert(0, f"{now_utc()} - [INVALID_SIG] delivery={delivery_id}")
            save_store()
            raise HTTPException(status_code=401, detail="Invalid X-Webhook-Signature")
        sig_status = "VERIFIED"

    if delivery_id and delivery_id in store["seen_deliveries"]:
        return JSONResponse({"ok": True, "duplicate": True})
    if delivery_id:
        store["seen_deliveries"].append(delivery_id)

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        payload = {}

    pid = str(payload.get("id", ""))
    status = str(payload.get("status", ""))
    store["webhook_logs"].insert(0, f"{now_utc()} - [{sig_status}] id={pid} status={status} amount={payload.get('amount')}")
    if status.lower() == "paid" and pid in store["pending_orders"]:
        paid_order = {**store["pending_orders"].pop(pid), "paid_at": now_utc(), "via": "webhook"}
        store["paid_orders"][pid] = paid_order
        notify_order_paid(paid_order, pid)
    save_store()
    return JSONResponse({"ok": True})


# =====================================================================
# Interactive Telegram Bot (@VBZzzHostbot) via Webhook
# =====================================================================
PUBLIC_WEB_URL = os.getenv("RENDER_EXTERNAL_URL", "https://vbzzz-host-1.onrender.com").strip().rstrip("/")

BOT_CATALOG: Dict[str, List[Dict[str, Any]]] = {
    "Python": [
        {"key": "py_1gb", "name": "Starter 1GB", "ram": "1GB RAM · 1 CPU · 5GB Disk", "price": 1.00},
        {"key": "py_2gb", "name": "Standard 2GB", "ram": "2GB RAM · 2 CPU · 10GB Disk", "price": 2.00},
        {"key": "py_4gb", "name": "Pro 4GB", "ram": "4GB RAM · 3 CPU · 20GB Disk", "price": 4.00},
    ],
    "Node.js": [
        {"key": "node_1gb", "name": "Starter 1GB", "ram": "1GB RAM · 1 CPU · 5GB Disk", "price": 1.00},
        {"key": "node_2gb", "name": "Standard 2GB", "ram": "2GB RAM · 2 CPU · 10GB Disk", "price": 2.00},
        {"key": "node_4gb", "name": "Pro 4GB", "ram": "4GB RAM · 3 CPU · 20GB Disk", "price": 4.00},
    ],
    "Bun": [
        {"key": "bun_1gb", "name": "Starter 1GB", "ram": "1GB RAM · 1 CPU · 5GB Disk", "price": 1.00},
        {"key": "bun_2gb", "name": "Standard 2GB", "ram": "2GB RAM · 2 CPU · 10GB Disk", "price": 2.00},
    ],
    "Java": [
        {"key": "java_2gb", "name": "Standard 2GB", "ram": "2GB RAM · 2 CPU · 10GB Disk", "price": 2.50},
        {"key": "java_4gb", "name": "Pro 4GB", "ram": "4GB RAM · 3 CPU · 20GB Disk", "price": 4.50},
    ],
}


def _find_plan(lang: str, plan_key: str) -> Optional[Dict[str, Any]]:
    for p in BOT_CATALOG.get(lang, []):
        if p["key"] == plan_key:
            return p
    return None


def _bot_main_reply_kb() -> Dict[str, Any]:
    return {
        "keyboard": [
            [{"text": "🖥️ Host Code"}, {"text": "📦 My Services"}],
            [{"text": "👤 Account"}, {"text": "🌐 បើកវេបសាយ"}],
        ],
        "resize_keyboard": True,
    }


def _bot_api_sync(method: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    token = (os.getenv("BOT_TOKEN", "") or BOT_TOKEN).strip()
    if not token:
        return {}
    try:
        with httpx.Client(timeout=15.0) as client:
            r = client.post(f"https://api.telegram.org/bot{token}/{method}", json=payload)
            return r.json()
    except Exception as exc:
        log_error("BOT_API", f"{method} failed: {exc}")
        return {}


async def _bot_api(method: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    token = (os.getenv("BOT_TOKEN", "") or BOT_TOKEN).strip()
    if not token:
        return {}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.post(f"https://api.telegram.org/bot{token}/{method}", json=payload)
            return r.json()
    except Exception as exc:
        log_error("BOT_API", f"{method} failed: {exc}")
        return {}


async def _send_bot_home(chat_id: int, first_name: str) -> None:
    text = (
        f"👋 សូមស្វាគមន៍ {first_name or 'បង'} មកកាន់ **VBZzz ANGKOR Hosting Bot**!\n\n"
        f"សូមជ្រើសរើសម៉ឺនុយខាងក្រោម៖\n"
        f"• 🖥️ **Host Code** — មើល និងទិញកញ្ចប់ Hosting ទាំងអស់\n"
        f"• 📦 **My Services** — មើល Hosting ដែលបងបានទិញ\n"
        f"• 👤 **Account** — ព័ត៌មានគណនីរបស់បង\n"
        f"• 🌐 ចូលវេបសាយដើម្បី Upload និងរត់កូដ!"
    )
    await _bot_api("sendMessage", {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "Markdown",
        "reply_markup": _bot_main_reply_kb(),
    })


async def _send_bot_hostcode(chat_id: int) -> None:
    buttons = [
        [{"text": "🐍 Python Hosting", "callback_data": "bot_lang:Python"}, {"text": "🟩 Node.js Hosting", "callback_data": "bot_lang:Node.js"}],
        [{"text": "🥟 Bun Hosting", "callback_data": "bot_lang:Bun"}, {"text": "☕ Java Hosting", "callback_data": "bot_lang:Java"}],
        [{"text": "🌐 បើកវេបសាយ (Web Panel)", "url": PUBLIC_WEB_URL}],
    ]
    await _bot_api("sendMessage", {
        "chat_id": chat_id,
        "text": "🖥️ **ជ្រើសរើសប្រភេទ Host Code ដែលបងចង់ទិញ៖**",
        "parse_mode": "Markdown",
        "reply_markup": {"inline_keyboard": buttons},
    })


async def _send_bot_lang_plans(chat_id: int, lang: str) -> None:
    plans = BOT_CATALOG.get(lang, [])
    if not plans:
        return
    rows = []
    lines = [f"⚡ **កញ្ចប់ {lang} Hosting (រយៈពេល 1 ខែ)៖**\n"]
    for p in plans:
        lines.append(f"• **{p['name']}** — {p['ram']} — **`${p['price']:.2f}`**")
        rows.append([{"text": f"🛒 ទិញ {p['name']} (${p['price']:.2f})", "callback_data": f"bot_buy:{lang}:{p['key']}"}])
    rows.append([{"text": "⬅️ ត្រឡប់ក្រោយ", "callback_data": "bot_hostcode"}])
    await _bot_api("sendMessage", {
        "chat_id": chat_id,
        "text": "\n".join(lines),
        "parse_mode": "Markdown",
        "reply_markup": {"inline_keyboard": rows},
    })


async def _send_bot_services(chat_id: int) -> None:
    uid = str(chat_id)
    orders = [
        (pid, o) for pid, o in store.get("paid_orders", {}).items()
        if isinstance(o, dict) and str(o.get("buyer_telegram_id", "")) == uid
    ]
    if not orders:
        await _bot_api("sendMessage", {
            "chat_id": chat_id,
            "text": "📦 បងមិនទាន់មាន Hosting Server នៅឡើយទេ។\nសូមចុច **🖥️ Host Code** ដើម្បីទិញកញ្ចប់!",
            "parse_mode": "Markdown",
            "reply_markup": {"inline_keyboard": [[{"text": "🖥️ មើលកញ្ចប់ Host Code", "callback_data": "bot_hostcode"}]]},
        })
        return
    now_ts = time.time()
    lines = [f"📦 **My Services ({len(orders)} Server)៖**\n"]
    for pid, o in orders[-10:]:
        exp_ts = ensure_order_expiry(o)
        rem_days = max(0, int((exp_ts - now_ts + 86399) // 86400)) if exp_ts > now_ts else 0
        st_label = f"🟢 នៅសល់ {rem_days} ថ្ងៃ" if rem_days > 0 else "🔴 ផុតកំណត់"
        lines.append(f"• **{o.get('server_name') or o.get('lang', 'Hosting')}** ({o.get('plan_name', '')})\n  {st_label} · Ref: `{pid}`")
    await _bot_api("sendMessage", {
        "chat_id": chat_id,
        "text": "\n".join(lines),
        "parse_mode": "Markdown",
        "reply_markup": {"inline_keyboard": [[{"text": "🚀 ចូលរត់កូដលើវេបសាយ", "url": PUBLIC_WEB_URL}]]},
    })


async def _send_bot_account(chat_id: int, user_obj: Dict[str, Any]) -> None:
    uid = str(chat_id)
    name = " ".join(p for p in (str(user_obj.get("first_name", "")), str(user_obj.get("last_name", ""))) if p).strip() or "User"
    username = f"@{user_obj['username']}" if user_obj.get("username") else "គ្មាន"
    srv_count = sum(
        1 for o in store.get("paid_orders", {}).values()
        if isinstance(o, dict) and str(o.get("buyer_telegram_id", "")) == uid
    )
    text = (
        f"👤 **គណនីរបស់បង (Account)**\n\n"
        f"• ឈ្មោះ: **{name}**\n"
        f"• Telegram ID: `{uid}`\n"
        f"• Username: {username}\n"
        f"• Servers ដែលបានទិញ: **{srv_count}**"
    )
    await _bot_api("sendMessage", {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "Markdown",
        "reply_markup": {"inline_keyboard": [[{"text": "🌐 បើកវេបសាយ (Web Panel)", "url": PUBLIC_WEB_URL}]]},
    })


async def _handle_bot_buy(chat_id: int, user_obj: Dict[str, Any], lang: str, plan_key: str) -> None:
    plan = _find_plan(lang, plan_key)
    if not plan:
        return
    cfg = get_khqr_config()
    if not cfg["api_key"]:
        await _bot_api("sendMessage", {
            "chat_id": chat_id,
            "text": "⚠️ KHQR_API_KEY មិនទាន់បានកំណត់នៅលើ Server ទេ សូមទាក់ទងអេតមីន!",
        })
        return
    amount = round(float(plan["price"]), 2)
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            r = await client.post(
                f"{cfg['base_url']}/api/v1/aba/create",
                headers={"Authorization": f"Bearer {cfg['api_key']}", "Content-Type": "application/json"},
                json={"amount": amount},
            )
            data = r.json()
    except Exception as exc:
        log_error("BOT_ABA_CREATE", str(exc))
        await _bot_api("sendMessage", {"chat_id": chat_id, "text": f"❌ មិនអាចបង្កើត KHQR បានទេ: {exc}"})
        return

    if r.status_code >= 400 or data.get("ok") is False:
        err_msg = data.get("msg") or data.get("error") or f"HTTP {r.status_code}"
        await _bot_api("sendMessage", {"chat_id": chat_id, "text": f"❌ បង្កើត KHQR បរាជ័យ: {err_msg}"})
        return

    payment_obj = data.get("payment") if isinstance(data.get("payment"), dict) else data
    pid = str(payment_obj.get("id") or data.get("id") or "")
    qr_image = payment_obj.get("qr_image") or data.get("qr_image", "")
    buyer_name = " ".join(p for p in (str(user_obj.get("first_name", "")), str(user_obj.get("last_name", ""))) if p).strip() or "Telegram User"

    if pid:
        store["pending_orders"][pid] = {
            "id": pid,
            "amount": amount,
            "server_name": f"{lang} {plan['name']}",
            "lang": lang,
            "plan_name": plan["name"],
            "months": 1,
            "buyer_telegram_id": str(chat_id),
            "buyer_name": buyer_name,
            "via": "telegram_bot",
            "created_at": now_utc(),
        }
        save_store()

    caption = (
        f"💳 **ABA KHQR · VBZzz ANGKOR KH**\n\n"
        f"• កញ្ចប់: **{lang} — {plan['name']}**\n"
        f"• តម្លៃ: **`${amount:.2f} USD`**\n"
        f"• Ref: `{pid}`\n\n"
        f"សូមស្កេន KHQR ខាងលើដើម្បីបង់ប្រាក់ រួចចុចប៊ូតុង **✓ បង់ប្រាក់រួចរាល់**!"
    )
    kb = {
        "inline_keyboard": [
            [{"text": "✓ បង់ប្រាក់រួចរាល់", "callback_data": f"bot_check:{pid}"}],
            [{"text": "🌐 បើកវេបសាយ", "url": PUBLIC_WEB_URL}],
        ]
    }
    if qr_image and qr_image.startswith("http"):
        await _bot_api("sendPhoto", {"chat_id": chat_id, "photo": qr_image, "caption": caption, "parse_mode": "Markdown", "reply_markup": kb})
    else:
        await _bot_api("sendMessage", {"chat_id": chat_id, "text": caption, "parse_mode": "Markdown", "reply_markup": kb})


async def _handle_bot_check(chat_id: int, cb_id: str, pid: str) -> None:
    cfg = get_khqr_config()
    if not cfg["api_key"]:
        await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": "KHQR_API_KEY not configured", "show_alert": True})
        return
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.get(
                f"{cfg['base_url']}/api/v1/payment",
                headers={"Authorization": f"Bearer {cfg['api_key']}"},
                params={"id": pid},
            )
            data = r.json()
    except Exception:
        await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": "ពិនិត្យបរាជ័យ សូមសាកម្ដងទៀត!", "show_alert": True})
        return

    payment = data.get("payment") if isinstance(data.get("payment"), dict) else data
    status = str(payment.get("status", "")).lower()
    if status == "paid":
        if pid in store["pending_orders"]:
            paid_order = {**store["pending_orders"].pop(pid), "paid_at": now_utc()}
            store["paid_orders"][pid] = paid_order
            notify_order_paid(paid_order, pid)
            save_store()
        await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": "✅ បង់ប្រាក់ជោគជ័យ!"})
        await _bot_api("sendMessage", {
            "chat_id": chat_id,
            "text": f"✅ **បង់ប្រាក់ជោគជ័យ!** (Ref: `{pid}`)\nសូមចុចប៊ូតុងខាងក្រោមដើម្បីចូលរត់កូដលើវេបសាយ!",
            "parse_mode": "Markdown",
            "reply_markup": {"inline_keyboard": [[{"text": "🚀 ចូលរត់កូដលើវេបសាយ", "url": PUBLIC_WEB_URL}]]},
        })
    else:
        await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": f"⏳ មិនទាន់ឃើញការបង់ប្រាក់ទេ ({status or 'Pending'})", "show_alert": True})


@app.post("/api/telegram/webhook")
async def telegram_bot_webhook(request: Request) -> JSONResponse:
    try:
        update = await request.json()
    except Exception:
        return JSONResponse({"ok": True})

    if "message" in update and isinstance(update["message"], dict):
        msg = update["message"]
        chat = msg.get("chat") or {}
        chat_id = chat.get("id")
        text_val = str(msg.get("text", "")).strip()
        user_obj = msg.get("from") or {}
        if chat_id:
            if text_val.startswith("/start"):
                await _send_bot_home(chat_id, str(user_obj.get("first_name", "")))
            elif "Host Code" in text_val:
                await _send_bot_hostcode(chat_id)
            elif "My Services" in text_val:
                await _send_bot_services(chat_id)
            elif "Account" in text_val:
                await _send_bot_account(chat_id, user_obj)
            elif "បើកវេបសាយ" in text_val:
                await _bot_api("sendMessage", {
                    "chat_id": chat_id,
                    "text": "🌐 ចុចប៊ូតុងខាងក្រោមដើម្បីចូលវេបសាយ VBZzz ANGKOR៖",
                    "reply_markup": {"inline_keyboard": [[{"text": "🚀 បើកវេបសាយ (Web Panel)", "url": PUBLIC_WEB_URL}]]},
                })
    elif "callback_query" in update and isinstance(update["callback_query"], dict):
        cb = update["callback_query"]
        cb_id = str(cb.get("id", ""))
        cb_data = str(cb.get("data", ""))
        user_obj = cb.get("from") or {}
        msg = cb.get("message") or {}
        chat_id = (msg.get("chat") or {}).get("id") or user_obj.get("id")
        if chat_id:
            if cb_data == "bot_hostcode":
                await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
                await _send_bot_hostcode(chat_id)
            elif cb_data.startswith("bot_lang:"):
                await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
                await _send_bot_lang_plans(chat_id, cb_data.split(":", 1)[1])
            elif cb_data.startswith("bot_buy:"):
                await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": "កំពុងបង្កើត ABA KHQR..."})
                parts = cb_data.split(":", 2)
                if len(parts) == 3:
                    await _handle_bot_buy(chat_id, user_obj, parts[1], parts[2])
            elif cb_data.startswith("bot_check:"):
                await _handle_bot_check(chat_id, cb_id, cb_data.split(":", 1)[1])

    return JSONResponse({"ok": True})


@app.get("/api/user/orders")
def user_orders(request: Request) -> Dict[str, Any]:
    user = require_user(request)
    uid = str(user.get("telegramId", ""))
    items = [
        {"id": pid, **o}
        for pid, o in store.get("paid_orders", {}).items()
        if isinstance(o, dict) and str(o.get("buyer_telegram_id", "")) == uid
    ]
    return {"ok": True, "orders": items}


# --- Admin Settings (Telegram ID 7071233939 ONLY) ---
@app.get("/api/admin/settings")
def admin_get_settings(request: Request) -> Dict[str, Any]:
    require_admin(request)
    s = dict(store["settings"])
    s["khqrApiKeySet"] = bool(s.get("khqrApiKey"))
    s["khqrWebhookSecretSet"] = bool(s.get("khqrWebhookSecret"))
    return {"ok": True, "settings": s}


@app.post("/api/admin/settings")
async def admin_save_settings(request: Request) -> Dict[str, Any]:
    require_admin(request)
    body = await request.json()
    allowed = (
        "brandTop", "brandSub", "logoUrl", "announcement",
        "maintenance", "maintenanceMsg", "abaEnabled",
        "khqrBaseUrl", "khqrApiKey", "khqrWebhookSecret",
    )
    for k in allowed:
        if k in body:
            store["settings"][k] = body[k]
    save_store()
    return {"ok": True}


@app.get("/api/admin/logs")
def admin_get_logs(request: Request) -> Dict[str, Any]:
    require_admin(request)
    return {
        "ok": True,
        "error_logs": store["error_logs"],
        "webhook_logs": store["webhook_logs"],
        "pending_orders": store["pending_orders"],
        "paid_orders": store["paid_orders"],
    }