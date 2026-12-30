import atexit
import base64
import hashlib
import hmac
import html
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
from urllib.parse import urlencode
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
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
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "").strip()
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
TURNSTILE_SITE_KEY = os.getenv("TURNSTILE_SITE_KEY", "").strip()
TURNSTILE_SECRET_KEY = os.getenv("TURNSTILE_SECRET_KEY", "").strip()

COOKIE_NAME = "vbzzz_session"
SESSION_MAX_AGE = 60 * 60 * 24 * 365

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
    "TURNSTILE_SECRET_KEY",
}

app = FastAPI(title="VBZzz ANGKOR Hosting API + khqrpay.site")

if (BASE_DIR / "static").exists():
    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

DEFAULT_STATE: Dict[str, Any] = {
    "settings": {
        "brandTop": "VBZzz",
        "brandSub": "ANGKOR",
        "logoUrl": "",
        "bannerUrl": "",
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
    "bot_users": {},
    "banned_users": [],
    "api_keys": {},
    "announcements": [],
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
                for k in ("pending_orders", "paid_orders", "users", "bot_users", "api_keys"):
                    if isinstance(data.get(k), dict):
                        merged[k] = data[k]
                for k in ("announcements", "error_logs", "webhook_logs", "seen_deliveries", "banned_users"):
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


def _record_announcement(text: str, source: str = "admin") -> None:
    clean = str(text or "").strip()
    if not clean:
        return
    anns = store.setdefault("announcements", [])
    item = {
        "id": secrets.token_hex(6),
        "text": clean[:2000],
        "source": source,
        "created_at": now_utc(),
    }
    anns.insert(0, item)
    store["announcements"] = anns[:30]
    store["settings"]["announcement"] = clean[:500]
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
            detail="សូម Login ជាមួយ Telegram ឬ Email ជាមុនសិន ដើម្បីគ្រប់គ្រង និងរត់កូដ!",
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


BINARY_EXTS = {
    ".zip", ".tar", ".gz", ".7z", ".rar", ".png", ".jpg", ".jpeg", ".gif",
    ".webp", ".ico", ".mp3", ".mp4", ".wav", ".pdf", ".exe", ".dll", ".so",
    ".pyc", ".pyo", ".db", ".sqlite", ".sqlite3", ".bin", ".class", ".jar",
}
BACKUP_MAX_BYTES = 256 * 1024  # 256 KB per text file persisted in runtime_state.json

def _backup_key(owner_id: str, server_id: str) -> str:
    return f"{_sanitize_id(owner_id)}::{_sanitize_id(server_id)}"

def _restore_workspace_backups(owner_id: str, server_id: str, root: Path) -> None:
    backups = store.get("workspace_backups", {}).get(_backup_key(owner_id, server_id), {})
    if not isinstance(backups, dict):
        return
    for rel_path, b64_data in backups.items():
        if not isinstance(b64_data, str):
            continue
        try:
            target = (root / str(rel_path).lstrip("/\\")).resolve()
            target.relative_to(root)
            if not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(base64.b64decode(b64_data))
        except Exception:
            continue

def _save_workspace_backup(owner_id: str, server_id: str, rel_path: str, raw: bytes) -> None:
    if len(raw) > BACKUP_MAX_BYTES:
        return
    key = _backup_key(owner_id, server_id)
    rel = str(rel_path).strip().lstrip("/\\")
    if not rel:
        return
    ws_b = store.setdefault("workspace_backups", {})
    bucket = ws_b.setdefault(key, {})
    bucket[rel] = base64.b64encode(raw).decode("ascii")
    save_store()

def _remove_workspace_backup(owner_id: str, server_id: str, rel_path: Optional[str] = None) -> None:
    ws_b = store.get("workspace_backups")
    if not isinstance(ws_b, dict):
        return
    key = _backup_key(owner_id, server_id)
    if rel_path is None:
        if key in ws_b:
            ws_b.pop(key, None)
            save_store()
        return
    bucket = ws_b.get(key)
    if isinstance(bucket, dict):
        rel = str(rel_path).strip().lstrip("/\\")
        removed = False
        for k in list(bucket.keys()):
            if k == rel or k.startswith(rel.rstrip("/") + "/"):
                bucket.pop(k, None)
                removed = True
        if removed:
            save_store()

def _workspace_root(owner_id: str, server_id: str) -> Path:
    root = (WORKSPACES_DIR / _sanitize_id(owner_id) / _sanitize_id(server_id)).resolve()
    root.mkdir(parents=True, exist_ok=True)
    _restore_workspace_backups(owner_id, server_id, root)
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


def _dir_size_mb(root: Path) -> float:
    total = 0
    try:
        for p in root.rglob("*"):
            if p.is_file():
                try:
                    total += p.stat().st_size
                except OSError:
                    pass
    except Exception:
        pass
    return round(total / (1024 * 1024), 2)


def _read_proc_metrics(pid: Optional[int], entry: Dict[str, Any], root: Path) -> Dict[str, Any]:
    disk_mb = _dir_size_mb(root)
    if not pid:
        return {"cpu_pct": 0.0, "mem_mb": 0.0, "disk_mb": disk_mb, "net_in_kb": 0.0, "net_out_kb": 0.0}

    mem_mb = 0.0
    cpu_pct = 0.0
    net_in_kb = 0.0
    net_out_kb = 0.0

    # Memory (VmRSS from /proc/<pid>/status)
    try:
        status_txt = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="ignore")
        for line in status_txt.splitlines():
            if line.startswith("VmRSS:"):
                kb = int(line.split()[1])
                mem_mb = round(kb / 1024.0, 2)
                break
    except Exception:
        pass

    # CPU % delta from /proc/<pid>/stat
    try:
        stat_parts = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore").split(")")[-1].split()
        utime = int(stat_parts[11])
        stime = int(stat_parts[12])
        total_ticks = utime + stime
        clk = os.sysconf(os.sysconf_names.get("SC_CLK_TCK", "SC_CLK_TCK")) if hasattr(os, "sysconf") else 100
        now_t = time.time()
        prev = entry.get("_cpu_prev")
        if prev:
            dt = now_t - prev[0]
            if dt > 0.2:
                cpu_pct = round(max(0.0, ((total_ticks - prev[1]) / clk) / dt * 100.0), 2)
        entry["_cpu_prev"] = (now_t, total_ticks)
    except Exception:
        pass

    # Network / IO bytes estimate from /proc/<pid>/io (read_bytes / write_bytes)
    try:
        io_txt = Path(f"/proc/{pid}/io").read_text(encoding="utf-8", errors="ignore")
        for line in io_txt.splitlines():
            if line.startswith("rchar:"):
                net_in_kb = round(int(line.split()[1]) / 1024.0, 2)
            elif line.startswith("wchar:"):
                net_out_kb = round(int(line.split()[1]) / 1024.0, 2)
    except Exception:
        pass

    # Fallback modest active estimate if /proc/<pid>/io is restricted
    if mem_mb > 0 and cpu_pct == 0.0 and entry.get("status") == "running":
        cpu_pct = 0.25

    return {
        "cpu_pct": cpu_pct,
        "mem_mb": mem_mb,
        "disk_mb": disk_mb,
        "net_in_kb": net_in_kb,
        "net_out_kb": net_out_kb,
    }


def _serialize_status(entry: Dict[str, Any], root: Path) -> Dict[str, Any]:
    proc = entry.get("proc")
    is_installing = bool(entry.get("installing"))
    is_running = is_installing or (proc is not None and proc.poll() is None)
    entry["status"] = "running" if is_running else "offline"
    live_pid = proc.pid if (proc is not None and proc.poll() is None) else None
    uptime = int(time.time() - entry["started_at"]) if is_running and entry["started_at"] else 0
    metrics = _read_proc_metrics(live_pid, entry, root)
    return {
        "ok": True,
        "status": entry["status"],
        "installing": is_installing,
        "pid": live_pid,
        "uptime_sec": max(0, uptime),
        "exit_code": entry.get("exit_code"),
        "cmd": entry.get("cmd", ""),
        "logs": list(entry["logs"]),
        "file_count": sum(1 for _ in root.iterdir()),
        "metrics": metrics,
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
    if target.suffix.lower() in BINARY_EXTS:
        raise HTTPException(status_code=400, detail="ឯកសារប្រភេទ Binary/Image/ZIP មិនអាចកែជាកូដអក្សរបានទេ។")
    raw_bytes = target.read_bytes()
    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            content = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            content = raw_bytes.decode("latin-1", errors="replace")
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
    _save_workspace_backup(user["telegramId"], server_id, path, raw)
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


@app.post("/api/servers/{server_id}/files/delete_all")
async def server_delete_all_files(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    body = await request.json() if (await request.body()) else {}
    paths = body.get("paths")
    root = _workspace_root(user["telegramId"], server_id)
    deleted = 0
    if isinstance(paths, list) and len(paths) > 0:
        for rel in paths:
            try:
                target = _safe_path(root, str(rel))
                if target.exists():
                    if target.is_dir():
                        shutil.rmtree(target)
                    else:
                        target.unlink()
                    deleted += 1
            except Exception:
                pass
    else:
        for item in list(root.iterdir()):
            if item.name.startswith(".vbzzz_"):
                if item.is_dir():
                    shutil.rmtree(item, ignore_errors=True)
                else:
                    item.unlink(missing_ok=True)
                continue
            try:
                if item.is_dir():
                    shutil.rmtree(item)
                else:
                    item.unlink()
                deleted += 1
            except Exception:
                pass
    return {"ok": True, "deleted": deleted, "files": _list_workspace_files(root)}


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
        entry["logs"].append("[VBZzz Angkor Daemon]: Checking server disk space usage, this could take a few seconds...")
        entry["logs"].append("[VBZzz Angkor Daemon]: Updating process configuration files...")
        entry["logs"].append("[VBZzz Angkor Daemon]: Ensuring file permissions are set correctly, this could take a few seconds...")
        entry["logs"].append("container@pterodactyl~ Server marked as starting...")
        entry["logs"].append("[VBZzz Angkor Daemon]: Pulling Docker container image, this could take a few minutes to complete...")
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
    entry["logs"].append("container@pterodactyl~ Server marked as offline...")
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


@app.post("/api/servers/{server_id}/logs/clear")
def server_clear_logs(server_id: str, request: Request) -> Dict[str, Any]:
    user = require_user(request)
    key = _proc_key(user["telegramId"], server_id)
    root = _workspace_root(user["telegramId"], server_id)
    entry = _get_or_create_entry(key)
    entry["logs"].clear()
    if entry.get("status") != "running":
        entry["logs"].append("container@pterodactyl~ Server marked as offline...")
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
        "announcements": store.get("announcements", [])[:20],
        "brandTop": s.get("brandTop", "VBZzz"),
        "brandSub": s.get("brandSub", "ANGKOR"),
        "logoUrl": s.get("logoUrl", ""),
        "bannerUrl": s.get("bannerUrl", ""),
        "turnstileEnabled": bool(TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY),
        "turnstileSiteKey": TURNSTILE_SITE_KEY if (TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY) else "",
    }


@app.post("/api/security/turnstile/verify")
async def verify_turnstile(request: Request) -> JSONResponse:
    site_key = (os.getenv("TURNSTILE_SITE_KEY", "") or TURNSTILE_SITE_KEY).strip()
    secret_key = (os.getenv("TURNSTILE_SECRET_KEY", "") or TURNSTILE_SECRET_KEY).strip()
    if not (site_key and secret_key):
        return JSONResponse(
            {"ok": False, "error": "Cloudflare Turnstile is not configured on the server yet."},
            status_code=400,
        )
    try:
        body = await request.json()
    except Exception:
        body = {}
    token = str(body.get("token", "")).strip()
    if not token:
        return JSONResponse({"ok": False, "error": "Missing Turnstile token."}, status_code=400)

    xff = request.headers.get("x-forwarded-for", "")
    remote_ip = xff.split(",")[0].strip() if xff else (request.client.host if request.client else "")
    payload = {"secret": secret_key, "response": token}
    if remote_ip:
        payload["remoteip"] = remote_ip

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.post("https://challenges.cloudflare.com/turnstile/v0/siteverify", data=payload)
            result = r.json()
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"Verification request failed: {exc}"}, status_code=502)

    if not result.get("success"):
        return JSONResponse(
            {
                "ok": False,
                "error": "Security verification failed. Please try again.",
                "codes": result.get("error-codes", []),
            },
            status_code=403,
        )

    ts = str(int(time.time()))
    sig = hmac.new(SESSION_SECRET.encode("utf-8"), f"vbz_verified:{ts}".encode("utf-8"), hashlib.sha256).hexdigest()
    cookie_val = f"{ts}.{sig}"
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    resp = JSONResponse({"ok": True, "hostname": result.get("hostname", "")})
    resp.set_cookie(
        key="vbz_verified",
        value=cookie_val,
        max_age=3600,
        httponly=True,
        samesite="lax",
        secure=(proto == "https"),
    )
    return resp


@app.get("/health")
def health() -> Dict[str, Any]:
    cfg = get_khqr_config()
    return {
        "ok": True,
        "service": "vbzzz-angkor",
        "bot_username": TELEGRAM_BOT_USERNAME,
        "admin_id_configured": bool(ADMIN_TELEGRAM_ID),
        "telegram_configured": bool(BOT_TOKEN),
        "google_configured": bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET),
        "turnstile_configured": bool(TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY),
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


# --- Google OAuth 2.0 Login (accounts.google.com picker) ---
def _google_redirect_uri(request: Request) -> str:
    env_uri = os.getenv("GOOGLE_REDIRECT_URI", "").strip()
    if env_uri:
        return env_uri
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    return f"{proto}://{host}/api/auth/google/callback"


@app.get("/api/auth/google/login")
def google_login(request: Request) -> RedirectResponse:
    client_id = (os.getenv("GOOGLE_CLIENT_ID", "") or GOOGLE_CLIENT_ID).strip()
    client_secret = (os.getenv("GOOGLE_CLIENT_SECRET", "") or GOOGLE_CLIENT_SECRET).strip()
    if not client_id or not client_secret:
        return RedirectResponse(url="/?auth_error=google_not_configured", status_code=302)

    state_token = secrets.token_urlsafe(24)
    params = {
        "client_id": client_id,
        "redirect_uri": _google_redirect_uri(request),
        "response_type": "code",
        "scope": "openid email profile",
        "prompt": "select_account",
        "state": state_token,
    }
    res = RedirectResponse(url="https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params), status_code=302)
    is_https = request.headers.get("x-forwarded-proto", request.url.scheme) == "https"
    res.set_cookie("vbzzz_oauth_state", state_token, max_age=600, httponly=True, samesite="lax", secure=is_https)
    return res


@app.get("/api/auth/google/callback")
async def google_callback(request: Request, code: str = "", state: str = "", error: str = "") -> RedirectResponse:
    if error or not code:
        return RedirectResponse(url="/?auth_error=google_cancelled", status_code=302)
    saved_state = request.cookies.get("vbzzz_oauth_state", "")
    if saved_state and state and not hmac.compare_digest(saved_state, state):
        return RedirectResponse(url="/?auth_error=google_invalid_state", status_code=302)

    client_id = (os.getenv("GOOGLE_CLIENT_ID", "") or GOOGLE_CLIENT_ID).strip()
    client_secret = (os.getenv("GOOGLE_CLIENT_SECRET", "") or GOOGLE_CLIENT_SECRET).strip()
    if not client_id or not client_secret:
        return RedirectResponse(url="/?auth_error=google_not_configured", status_code=302)

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            tok_res = await client.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "code": code,
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "redirect_uri": _google_redirect_uri(request),
                    "grant_type": "authorization_code",
                },
            )
            tok_data = tok_res.json()
            access_token = tok_data.get("access_token", "")
            if not access_token:
                log_error("GOOGLE_AUTH", f"Token exchange failed: {tok_data}")
                return RedirectResponse(url="/?auth_error=google_token_failed", status_code=302)

            info_res = await client.get(
                "https://www.googleapis.com/oauth2/v3/userinfo",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            info = info_res.json()
    except Exception as exc:
        log_error("GOOGLE_AUTH", str(exc))
        return RedirectResponse(url="/?auth_error=google_network_error", status_code=302)

    sub = str(info.get("sub", "")).strip()
    email = str(info.get("email", "")).strip().lower()
    name = str(info.get("name", "")).strip() or (email.split("@")[0] if email else "Google User")
    picture = str(info.get("picture", "")).strip()
    uid = f"google_{sub[:16]}" if sub else ("google_" + hashlib.sha256(email.encode("utf-8")).hexdigest()[:12])

    user_payload = {
        "telegramId": uid,
        "name": name,
        "email": email,
        "username": email,
        "photo_url": picture,
        "provider": "google",
        "exp": int(time.time()) + SESSION_MAX_AGE,
    }
    session_token = sign_session(user_payload)
    is_https = request.headers.get("x-forwarded-proto", request.url.scheme) == "https"
    res = RedirectResponse(url="/?auth_ok=google", status_code=302)
    res.set_cookie(
        key=COOKIE_NAME,
        value=session_token,
        max_age=SESSION_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=is_https,
    )
    res.delete_cookie("vbzzz_oauth_state")
    return res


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
    "Game Hosting": [
        {"key": "game_2gb", "name": "Starter 2GB", "ram": "2GB RAM · 1 CPU · 15GB NVMe", "price": 2.50, "lang": "Java"},
        {"key": "game_4gb", "name": "Standard 4GB", "ram": "4GB RAM · 2 CPU · 30GB NVMe", "price": 5.00, "lang": "Java"},
        {"key": "game_8gb", "name": "Pro 8GB", "ram": "8GB RAM · 4 CPU · 60GB NVMe", "price": 9.50, "lang": "Java"},
    ],
    "Minecraft Hosting": [
        {"key": "mc_2gb", "name": "Paper 2GB", "ram": "2GB RAM · 1 CPU · 15GB NVMe", "price": 2.00, "lang": "Java"},
        {"key": "mc_4gb", "name": "SMP 4GB", "ram": "4GB RAM · 2 CPU · 30GB NVMe", "price": 4.00, "lang": "Java"},
        {"key": "mc_8gb", "name": "Modded 8GB", "ram": "8GB RAM · 4 CPU · 60GB NVMe", "price": 8.00, "lang": "Java"},
    ],
    "Web/App Hosting": [
        {"key": "web_1gb", "name": "Web Starter 1GB", "ram": "1GB RAM · 1 CPU · 10GB SSD", "price": 1.00, "lang": "Node.js"},
        {"key": "web_2gb", "name": "Web Pro 2GB", "ram": "2GB RAM · 2 CPU · 20GB SSD", "price": 2.50, "lang": "Node.js"},
        {"key": "web_4gb", "name": "App Scale 4GB", "ram": "4GB RAM · 3 CPU · 40GB SSD", "price": 4.50, "lang": "Bun"},
    ],
    "VPS Hosting": [
        {"key": "vps_2gb", "name": "VPS Nano 2GB", "ram": "2GB RAM · 1 vCPU · 25GB NVMe", "price": 5.00, "lang": "Python"},
        {"key": "vps_4gb", "name": "VPS Core 4GB", "ram": "4GB RAM · 2 vCPU · 50GB NVMe", "price": 9.00, "lang": "Python"},
        {"key": "vps_8gb", "name": "VPS Power 8GB", "ram": "8GB RAM · 4 vCPU · 100GB NVMe", "price": 16.00, "lang": "Python"},
    ],
    "Bot Hosting": [
        {"key": "bot_1gb", "name": "Bot Starter 1GB", "ram": "1GB RAM · 1 CPU · 5GB Disk", "price": 0.50, "lang": "Python"},
        {"key": "bot_2gb", "name": "Bot Standard 2GB", "ram": "2GB RAM · 2 CPU · 10GB Disk", "price": 1.50, "lang": "Python"},
        {"key": "bot_4gb", "name": "Bot Pro 4GB", "ram": "4GB RAM · 3 CPU · 20GB Disk", "price": 3.50, "lang": "Python"},
    ],
}

TOPUP_AMOUNTS = [0.50, 1.00, 1.50, 2.70, 3.50, 5.00, 10.00, 15.00, 20.00, 30.00, 40.00, 50.00]

BOT_STATES: Dict[str, Dict[str, Any]] = {}


def _btn(text: str, callback_data: str = "", url: str = "") -> Dict[str, Any]:
    """Create a Blue Telegram inline button (Bot API style='primary')."""
    b: Dict[str, Any] = {"text": text, "style": "primary"}
    if url:
        b["url"] = url
    else:
        b["callback_data"] = callback_data
    return b


def _esc(val: Any) -> str:
    return html.escape(str(val or ""))


def _find_plan(cat: str, plan_key: str) -> Optional[Dict[str, Any]]:
    for p in BOT_CATALOG.get(cat, []):
        if p["key"] == plan_key:
            return p
    return None


def _is_admin_id(uid: Any) -> bool:
    admin_id = (os.getenv("ADMIN_TELEGRAM_ID", "") or ADMIN_TELEGRAM_ID).strip()
    return bool(admin_id) and str(uid) == admin_id


def _is_banned_id(uid: Any) -> bool:
    return str(uid) in [str(x) for x in store.get("banned_users", [])]


def _ensure_bot_user(user_obj: Dict[str, Any]) -> Dict[str, Any]:
    uid = str(user_obj.get("id", "")).strip()
    users = store.setdefault("bot_users", {})
    existing = users.get(uid) if isinstance(users.get(uid), dict) else {}
    name = " ".join(p for p in (str(user_obj.get("first_name", "")), str(user_obj.get("last_name", ""))) if p).strip() or existing.get("name", "User")
    username = f"@{user_obj['username']}" if user_obj.get("username") else existing.get("username", "")
    rec = {
        "id": uid,
        "name": name,
        "username": username,
        "phone": existing.get("phone", ""),
        "email": existing.get("email", ""),
        "balance": round(float(existing.get("balance", 0.0) or 0.0), 2),
        "joined_at": existing.get("joined_at", now_utc()),
        "last_seen": now_utc(),
    }
    is_new = uid not in users
    users[uid] = rec
    if is_new:
        save_store()
    return rec


def _get_balance(uid: Any) -> float:
    u = store.get("bot_users", {}).get(str(uid))
    if isinstance(u, dict):
        return round(float(u.get("balance", 0.0) or 0.0), 2)
    return 0.0


def _adjust_balance(uid: Any, delta: float) -> float:
    uid_s = str(uid).strip()
    users = store.setdefault("bot_users", {})
    rec = users.get(uid_s)
    if not isinstance(rec, dict):
        rec = {"id": uid_s, "name": f"User {uid_s}", "username": "", "phone": "", "email": "", "balance": 0.0, "joined_at": now_utc(), "last_seen": now_utc()}
        users[uid_s] = rec
    new_bal = round(max(0.0, float(rec.get("balance", 0.0) or 0.0) + float(delta)), 2)
    rec["balance"] = new_bal
    save_store()
    return new_bal


def _brand_title() -> str:
    s = store.get("settings", {})
    top = str(s.get("brandTop", "VBZZ")).strip() or "VBZZ"
    sub = str(s.get("brandSub", "ANGKOR KH")).strip() or "ANGKOR KH"
    return f"{top} {sub}".strip()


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


def _bot_home_inline_kb(chat_id: int) -> Dict[str, Any]:
    rows = [
        [_btn("👤 Account", "vb_account"), _btn("💰 Add Fund", "vb_addfund")],
        [_btn("🛒 ទិញ Plan", "vb_plans"), _btn("📦 My Service", "vb_services")],
        [_btn("🔑 API Key", "vb_apikey:hide"), _btn("🔐 Login", "vb_login")],
        [_btn("⚙️ Setting", "vb_setting"), _btn("🌐 បើកវេបសាយ", url=PUBLIC_WEB_URL)],
    ]
    if _is_admin_id(chat_id):
        rows.append([_btn("👑 ផ្ទាំងអេតមីន (ADMIN)", "adm_menu")])
    return {"inline_keyboard": rows}


async def _send_bot_home(chat_id: int, first_name: str) -> None:
    safe_name = _esc(first_name or "បង")
    text = (
        f"សួរស្ដីបង <b>{safe_name}</b> !\n\n"
        f"ស្វាគមន៍បងមកកាន់ <b>VBZZ ANGKOR KH</b> ខ្ញុំបានធ្វើការចំណាយពេលដើម្បីបង្កើតវេបសាយ Hosting នេះទាំងអស់មូលឡើងមកដើម្បីអោយបងប្អូនដែលគាត់មានកូដហើយតែមិនដឹងយកទៅ Run នៅកន្លែងណា នឹងមិនចង់ទៅទិញ Servers / VPS អស់ថ្លៃ ។ ខ្ញុំបាទ <b>VBZZ ANGKOR HOSTING</b> ខ្ញុំរីខលមិនអោយបងប្អូនមកសាកប្រើប្រាស់ Web VBZZ Angkor KH មកធានាថាការរត់កូតនឹងរត់ហ្គេម លឿនរហ័សដូចហោះអព្ចឹាងហា ។\n\n"
        f"សូមកុំយក VBZz Angkor KH របស់ខ្ញុំដើម្បីយកទៅរត់កូដហើយក្លែងបន្លំជារបស់ខ្លួនហើយយកទៅលក់ ។ សូមកុំបោកប្រាស់នាក់ណាម្នាក់ព្រោះយើងគឺជាជនជាតិតែមួយហើយជាប្រជាពលរដ្ឋដូចគ្នាយើងរួមគ្នាសាមគ្គី ។ ហើយសង្ឃឹមថាមិនមានពួកជនបោកប្រាស់ទៅចុះ\n\n"
        f"សូមចុចប៉ូតុងដើម្បីប្រើមុខងារឬលុកអុីនអាខោនអុីម៉ែលដើម្បីចូលប្រើប្រាស់វេបសាយទាំងមូលបាន"
    )
    await _bot_api("sendMessage", {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "reply_markup": _bot_home_inline_kb(chat_id),
    })


async def _send_bot_account(chat_id: int, user_obj: Dict[str, Any]) -> None:
    u = _ensure_bot_user(user_obj)
    uid = str(chat_id)
    srv_count = sum(
        1 for o in store.get("paid_orders", {}).values()
        if isinstance(o, dict) and str(o.get("buyer_telegram_id", "")) == uid
    )
    text = (
        f"👤 <b>គណនីរបស់បង (Account)</b>\n\n"
        f"• ឈ្មោះ: <b>{_esc(u['name'])}</b>\n"
        f"• Telegram ID: <code>{uid}</code>\n"
        f"• Username: {_esc(u['username'] or 'គ្មាន')}\n"
        f"• សមតុល្យ (Balance): <b>${u['balance']:.2f} USD</b>\n"
        f"• Servers ដែលបានទិញ: <b>{srv_count}</b>"
    )
    kb = {"inline_keyboard": [
        [_btn("💰 Add Fund", "vb_addfund"), _btn("🛒 ទិញ Plan", "vb_plans")],
        [_btn("⬅️ ត្រឡប់ទំព័រដើម", "vb_home")],
    ]}
    await _bot_api("sendMessage", {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "reply_markup": kb})


async def _send_bot_addfund(chat_id: int) -> None:
    bal = _get_balance(chat_id)
    rows: List[List[Dict[str, Any]]] = []
    chunk: List[Dict[str, Any]] = []
    for amt in TOPUP_AMOUNTS:
        chunk.append(_btn(f"${amt:.2f}", f"vb_topup:{amt:.2f}"))
        if len(chunk) == 3:
            rows.append(chunk)
            chunk = []
    if chunk:
        rows.append(chunk)
    rows.append([_btn("⬅️ ត្រឡប់ទំព័រដើម", "vb_home")])
    text = (
        f"💰 <b>ដាក់ប្រាក់ចូលគណនី (Add Fund)</b>\n\n"
        f"• សមតុល្យបច្ចុប្បន្ន: <b>${bal:.2f} USD</b>\n\n"
        f"សូមជ្រើសរើសចំនួនទឹកប្រាក់ដែលបងចង់ដាក់ ដើម្បីបង្កើត ABA KHQR៖"
    )
    await _bot_api("sendMessage", {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "reply_markup": {"inline_keyboard": rows}})


async def _create_khqr_and_send(chat_id: int, amount: float, caption_title: str, pending_meta: Dict[str, Any]) -> None:
    cfg = get_khqr_config()
    if not cfg["api_key"]:
        await _bot_api("sendMessage", {
            "chat_id": chat_id,
            "text": "⚠️ API KHQR មិនទាន់បានកំណត់នៅលើ Server ទេ។ សូមទាក់ទងអេតមីន!",
        })
        return
    amount = round(float(amount), 2)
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
        await _bot_api("sendMessage", {"chat_id": chat_id, "text": f"❌ មិនអាចបង្កើត KHQR បានទេ: {_esc(exc)}", "parse_mode": "HTML"})
        return

    if r.status_code >= 400 or data.get("ok") is False:
        err_msg = data.get("msg") or data.get("error") or f"HTTP {r.status_code}"
        await _bot_api("sendMessage", {"chat_id": chat_id, "text": f"❌ បង្កើត KHQR បរាជ័យ: {_esc(err_msg)}", "parse_mode": "HTML"})
        return

    payment_obj = data.get("payment") if isinstance(data.get("payment"), dict) else data
    pid = str(payment_obj.get("id") or data.get("id") or "").strip()
    qr_image = str(payment_obj.get("qr_image") or data.get("qr_image") or "").strip()
    checkout_url = str(payment_obj.get("checkout_url") or data.get("checkout_url") or "").strip()
    aba_deeplink = str(payment_obj.get("aba_deeplink") or data.get("aba_deeplink") or "").strip()
    if pid:
        store["pending_orders"][pid] = {
            "id": pid,
            "amount": amount,
            "buyer_telegram_id": str(chat_id),
            "via": "telegram_bot",
            "created_at": now_utc(),
            **pending_meta,
        }
        save_store()

    caption = (
        f"💳 <b>ABA KHQR · {_esc(_brand_title())}</b>\n\n"
        f"{caption_title}\n"
        f"• ចំនួនទឹកប្រាក់: <b>${amount:.2f} USD</b>\n"
        f"• Ref: <code>{_esc(pid)}</code>\n\n"
        f"សូមស្កេន KHQR ខាងលើដើម្បីបង់ប្រាក់ រួចចុចប៊ូតុង <b>✓ បង់ប្រាក់រួចរាល់</b>!"
    )
    kb_rows: List[List[Dict[str, Any]]] = []
    if checkout_url.startswith("http"):
        kb_rows.append([_btn("📲 បើកទំព័រស្កេន QR (ABA)", url=checkout_url)])
    elif aba_deeplink.startswith("http"):
        kb_rows.append([_btn("📲 បើក ABA Pay", url=aba_deeplink)])
    kb_rows.append([_btn("✓ បង់ប្រាក់រួចរាល់", f"vb_check:{pid}")])
    kb_rows.append([_btn("⬅️ ត្រឡប់ទំព័រដើម", "vb_home")])
    kb = {"inline_keyboard": kb_rows}

    sent_photo = False
    token = (os.getenv("BOT_TOKEN", "") or BOT_TOKEN).strip()
    img_bytes: Optional[bytes] = None
    mime_type = "image/png"
    ext = "png"

    # Case 1: khqrpay.site returns data:image/...;base64,...
    if qr_image.startswith("data:image/") and "," in qr_image:
        try:
            header, b64_part = qr_image.split(",", 1)
            if "jpeg" in header or "jpg" in header:
                mime_type, ext = "image/jpeg", "jpg"
            img_bytes = base64.b64decode(b64_part.strip())
        except Exception as exc:
            log_error("BOT_QR_B64", str(exc))
    # Case 2: Raw base64 string without data: prefix
    elif qr_image and not qr_image.startswith("http") and len(qr_image) > 200:
        try:
            img_bytes = base64.b64decode(qr_image)
        except Exception as exc:
            log_error("BOT_QR_RAW_B64", str(exc))
    # Case 3: HTTP(S) URL — try direct sendPhoto first, then download bytes if Telegram rejects
    elif qr_image.startswith("http"):
        res_p = await _bot_api("sendPhoto", {"chat_id": chat_id, "photo": qr_image, "caption": caption, "parse_mode": "HTML", "reply_markup": kb})
        if res_p.get("ok"):
            sent_photo = True
        else:
            try:
                async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
                    ir = await client.get(qr_image)
                    if ir.status_code == 200 and ir.content:
                        img_bytes = ir.content
                        ct = ir.headers.get("content-type", "")
                        if "jpeg" in ct or "jpg" in ct:
                            mime_type, ext = "image/jpeg", "jpg"
            except Exception as exc:
                log_error("BOT_QR_DL", str(exc))

    # Upload decoded/downloaded QR image bytes directly to Telegram via multipart sendPhoto
    if not sent_photo and img_bytes and token:
        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                up = await client.post(
                    f"https://api.telegram.org/bot{token}/sendPhoto",
                    data={
                        "chat_id": str(chat_id),
                        "caption": caption,
                        "parse_mode": "HTML",
                        "reply_markup": json.dumps(kb),
                    },
                    files={"photo": (f"khqr.{ext}", img_bytes, mime_type)},
                )
                up_json = up.json()
                if up_json.get("ok"):
                    sent_photo = True
                else:
                    log_error("BOT_QR_UPLOAD", str(up_json))
        except Exception as exc:
            log_error("BOT_QR_UPLOAD_EXC", str(exc))

    if not sent_photo:
        await _bot_api("sendMessage", {"chat_id": chat_id, "text": caption, "parse_mode": "HTML", "reply_markup": kb})


async def _send_bot_plan_categories(chat_id: int) -> None:
    kb = {"inline_keyboard": [
        [_btn("🎮 Game Hosting", "vb_cat:Game Hosting"), _btn("⛏️ Minecraft Hosting", "vb_cat:Minecraft Hosting")],
        [_btn("🌐 Web/App Hosting", "vb_cat:Web/App Hosting"), _btn("🖥️ VPS Hosting", "vb_cat:VPS Hosting")],
        [_btn("🤖 Bot Hosting", "vb_cat:Bot Hosting")],
        [_btn("⬅️ ត្រឡប់ទំព័រដើម", "vb_home")],
    ]}
    await _bot_api("sendMessage", {
        "chat_id": chat_id,
        "text": "🛒 <b>ជ្រើសរើសប្រភេទ Hosting ដែលបងចង់ទិញ៖</b>",
        "parse_mode": "HTML",
        "reply_markup": kb,
    })


async def _send_bot_cat_plans(chat_id: int, cat: str) -> None:
    plans = BOT_CATALOG.get(cat, [])
    if not plans:
        return
    bal = _get_balance(chat_id)
    lines = [
        f"⚡ <b>កញ្ចប់ {_esc(cat)} (រយៈពេល 1 ខែ)</b>",
        f"💰 សមតុល្យរបស់បង: <b>${bal:.2f} USD</b>\n",
    ]
    rows: List[List[Dict[str, Any]]] = []
    for p in plans:
        lines.append(f"• <b>{_esc(p['name'])}</b> — {_esc(p['ram'])} — <b>${p['price']:.2f}</b>")
        rows.append([_btn(f"🛒 {p['name']} (${p['price']:.2f})", f"vb_pick:{cat}:{p['key']}")])
    rows.append([_btn("⬅️ ត្រឡប់រើសប្រភេទ", "vb_plans")])
    await _bot_api("sendMessage", {
        "chat_id": chat_id,
        "text": "\n".join(lines),
        "parse_mode": "HTML",
        "reply_markup": {"inline_keyboard": rows},
    })


async def _send_bot_services(chat_id: int) -> None:
    uid = str(chat_id)
    linked_emails = {
        str(eu.get("email", "")).strip().lower()
        for eu in store.get("users", {}).values()
        if isinstance(eu, dict) and str(eu.get("telegramId", "")) == uid and eu.get("email")
    }
    bu_email = str((store.get("bot_users", {}).get(uid) or {}).get("email", "")).strip().lower()
    if bu_email:
        linked_emails.add(bu_email)
    orders = [
        (pid, o) for pid, o in store.get("paid_orders", {}).items()
        if isinstance(o, dict) and o.get("purpose") != "topup" and (
            str(o.get("buyer_telegram_id", "")).strip() == uid
            or (linked_emails and str(o.get("buyer_email", "")).strip().lower() in linked_emails)
        )
    ]
    if not orders:
        await _bot_api("sendMessage", {
            "chat_id": chat_id,
            "text": "📦 បងមិនទាន់មាន Server នៅឡើយទេ។\nសូមចុច <b>🛒 ទិញ Plan</b> ដើម្បីទិញកញ្ចប់!",
            "parse_mode": "HTML",
            "reply_markup": {"inline_keyboard": [[_btn("🛒 ទិញ Plan", "vb_plans")], [_btn("⬅️ ត្រឡប់ទំព័រដើម", "vb_home")]]},
        })
        return
    now_ts = time.time()
    lines = [f"📦 <b>My Service ({len(orders)} Server)៖</b>\n"]
    for pid, o in orders[-10:]:
        exp_ts = ensure_order_expiry(o)
        rem_days = max(0, int((exp_ts - now_ts + 86399) // 86400)) if exp_ts > now_ts else 0
        st_label = f"🟢 នៅសល់ {rem_days} ថ្ងៃ" if rem_days > 0 else "🔴 ផុតកំណត់"
        lines.append(f"• <b>{_esc(o.get('server_name') or o.get('lang', 'Hosting'))}</b> ({_esc(o.get('plan_name', ''))})\n  {st_label} · Ref: <code>{_esc(pid)}</code>")
    kb = {"inline_keyboard": [
        [_btn("🚀 ចូលគ្រប់គ្រងលើវេបសាយ", url=PUBLIC_WEB_URL)],
        [_btn("⬅️ ត្រឡប់ទំព័រដើម", "vb_home")],
    ]}
    await _bot_api("sendMessage", {"chat_id": chat_id, "text": "\n".join(lines), "parse_mode": "HTML", "reply_markup": kb})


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
        pending = store["pending_orders"].pop(pid, None)
        if pending:
            paid_order = {**pending, "paid_at": now_utc()}
            store["paid_orders"][pid] = paid_order
            if pending.get("purpose") == "topup":
                amt = round(float(pending.get("amount", 0.0) or 0.0), 2)
                new_bal = _adjust_balance(chat_id, amt)
                await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": "✅ ដាក់ប្រាក់ជោគជ័យ!"})
                await _bot_api("sendMessage", {
                    "chat_id": chat_id,
                    "text": f"✅ <b>ដាក់ប្រាក់ជោគជ័យ +${amt:.2f} USD!</b>\n• សមតុល្យថ្មី: <b>${new_bal:.2f} USD</b>\n• Ref: <code>{_esc(pid)}</code>",
                    "parse_mode": "HTML",
                    "reply_markup": {"inline_keyboard": [[_btn("🛒 ទិញ Plan ឥឡូវនេះ", "vb_plans")], [_btn("⬅️ ត្រឡប់ទំព័រដើម", "vb_home")]]},
                })
            else:
                notify_order_paid(paid_order, pid)
                save_store()
                await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": "✅ បង់ប្រាក់ជោគជ័យ!"})
                await _bot_api("sendMessage", {
                    "chat_id": chat_id,
                    "text": f"✅ <b>បង់ប្រាក់ជោគជ័យ! Server <b>{_esc(paid_order.get('server_name', ''))}</b> ត្រូវបានបញ្ចូលទៅវេបសាយរួចរាល់!</b>\n• Ref: <code>{_esc(pid)}</code>",
                    "parse_mode": "HTML",
                    "reply_markup": {"inline_keyboard": [[_btn("🚀 ចូលវេបសាយ", url=PUBLIC_WEB_URL)], [_btn("📦 My Service", "vb_services")]]},
                })
        else:
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": "✅ បានទទួលការបង់ប្រាក់រួចហើយ!"})
    else:
        await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": f"⏳ មិនទាន់ឃើញការបង់ប្រាក់ទេ ({status or 'Pending'})", "show_alert": True})


def _get_user_api_key(uid: str) -> str:
    for key, rec in store.get("api_keys", {}).items():
        if isinstance(rec, dict) and str(rec.get("owner_id", "")) == str(uid):
            return key
    return ""


def _create_user_api_key(uid: str, name: str) -> str:
    keys = store.setdefault("api_keys", {})
    for old_k in [k for k, v in keys.items() if isinstance(v, dict) and str(v.get("owner_id", "")) == str(uid)]:
        keys.pop(old_k, None)
    new_key = "vbz_sk_" + secrets.token_hex(18)
    keys[new_key] = {"owner_id": str(uid), "owner_name": name, "created_at": now_utc()}
    save_store()
    return new_key


async def _send_bot_api_key(chat_id: int, reveal: bool = False) -> None:
    uid = str(chat_id)
    key = _get_user_api_key(uid)
    base_api = f"{PUBLIC_WEB_URL}/api/v1"
    if not key:
        key = _create_user_api_key(uid, str(store.get("bot_users", {}).get(uid, {}).get("name", "User")))
    shown_key = key if reveal else (key[:10] + "•" * 16 + key[-4:])
    text = (
        f"🔑 <b>API Key របស់បង</b>\n\n"
        f"• លីងវេបសាយ (Website): <code>{_esc(PUBLIC_WEB_URL)}</code>\n"
        f"• API Base URL: <code>{_esc(base_api)}</code>\n"
        f"• API Key: <code>{_esc(shown_key)}</code>\n\n"
        f"ប្រើ Header: <code>Authorization: Bearer YOUR_KEY</code>"
    )
    kb = {"inline_keyboard": [
        [_btn("🙈 លាក់ API key", "vb_apikey:hide"), _btn("👁️ មើល API", "vb_apikey:show")],
        [_btn("🔄 Reset API Key", "vb_apikey:reset"), _btn("📚 API Docs", "vb_api_docs")],
        [_btn("⬅️ ត្រឡប់ទំព័រដើម", "vb_home")],
    ]}
    await _bot_api("sendMessage", {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "reply_markup": kb})


async def _send_bot_api_docs(chat_id: int) -> None:
    key = _get_user_api_key(str(chat_id)) or "vbz_sk_YOUR_API_KEY"
    base_api = f"{PUBLIC_WEB_URL}/api/v1"
    text = (
        f"📚 <b>ឯកសារភ្ជាប់ API (API Docs)</b>\n\n"
        f"<b>Base URL:</b> <code>{_esc(base_api)}</code>\n"
        f"<b>Header:</b> <code>Authorization: Bearer {_esc(key)}</code>\n\n"
        f"<b>Endpoints៖</b>\n"
        f"• <code>GET {base_api}/plans</code> — មើលកញ្ចប់ Hosting ទាំងអស់\n"
        f"• <code>GET {base_api}/services</code> — មើល Server ដែលបានទិញ\n"
        f"• <code>GET {base_api}/balance</code> — ឆែកសមតុល្យលុយក្នុង Bot យើងផ្ទាល់\n"
        f"• <code>GET {base_api}/account</code> — មើលព័ត៌មានគណនី &amp; លុយ\n\n"
        f"<b>ឧទាហរណ៍ Python (ឆែកលុយ API)៖</b>\n"
        f"<pre>import requests\nheaders = {{\"Authorization\": \"Bearer {key}\"}}\nr = requests.get(\"{base_api}/balance\", headers=headers)\ndata = r.json()\nprint(\"Balance:\", data[\"balance_formatted\"])</pre>\n"
        f"<i>ឬប្រើ Header <code>X-API-Key: {key}</code> ឬ <code>?api_key={key}</code> ក៏បានដែរ។</i>"
    )
    kb = {"inline_keyboard": [[_btn("⬅️ ត្រឡប់ទៅ API Key", "vb_apikey:hide")]]}
    await _bot_api("sendMessage", {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "reply_markup": kb})


async def _send_bot_login_info(chat_id: int, user_obj: Dict[str, Any]) -> None:
    u = _ensure_bot_user(user_obj)
    uid = str(chat_id)
    linked_emails = [
        eu.get("email", "") for eu in store.get("users", {}).values()
        if isinstance(eu, dict) and str(eu.get("telegramId", "")) == uid and eu.get("email")
    ]
    gmail_txt = ", ".join(linked_emails) if linked_emails else (u.get("email") or "មិនទាន់ភ្ជាប់ Gmail ទេ")
    phone_txt = u.get("phone") or "មិនទាន់ចែករំលែក"
    text = (
        f"🔐 <b>ព័ត៌មានការចូលគណនី (Login Info)</b>\n\n"
        f"• <b>Gmail:</b> <code>{_esc(gmail_txt)}</code>\n"
        f"• <b>Telegram Name:</b> {_esc(u['name'])}\n"
        f"• <b>Telegram ID:</b> <code>{uid}</code>\n"
        f"• <b>លេខទូរស័ព្ទ:</b> <code>{_esc(phone_txt)}</code>"
    )
    kb = {"inline_keyboard": [
        [_btn("🌐 ចូលវេបសាយ (Login)", url=PUBLIC_WEB_URL)],
        [_btn("📱 ចែករំលែកលេខទូរស័ព្ទ", "vb_ask_phone")],
        [_btn("⬅️ ត្រឡប់ទំព័រដើម", "vb_home")],
    ]}
    await _bot_api("sendMessage", {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "reply_markup": kb})


async def _send_bot_setting(chat_id: int) -> None:
    s = store.get("settings", {})
    maint_txt = "🔴 កំពុងបិទជួសជុល" if s.get("maintenance") else "🟢 បើកដំណើរការធម្មតា"
    text = (
        f"⚙️ <b>ការកំណត់ (Setting)</b>\n\n"
        f"• ឈ្មោះវេបសាយ: <b>{_esc(_brand_title())}</b>\n"
        f"• ស្ថានភាពប្រព័ន្ធ: {maint_txt}\n"
        f"• លីងវេបសាយ: <code>{_esc(PUBLIC_WEB_URL)}</code>"
    )
    kb = {"inline_keyboard": [
        [_btn("🌐 បើកវេបសាយ", url=PUBLIC_WEB_URL)],
        [_btn("⬅️ ត្រឡប់ទំព័រដើម", "vb_home")],
    ]}
    await _bot_api("sendMessage", {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "reply_markup": kb})


async def _send_bot_admin_menu(chat_id: int) -> None:
    if not _is_admin_id(chat_id):
        return
    maint = bool(store.get("settings", {}).get("maintenance", False))
    kb = {"inline_keyboard": [
        [_btn("📊 ស្ថិតិ", "adm_stats"), _btn("📢 ផ្ញើសារ", "adm_broadcast")],
        [_btn("👥 អ្នកប្រើប្រាស់", "adm_users"), _btn("💳 ការកំណត់ API KHQR", "adm_khqr")],
        [_btn("🔴 បិទជួសជុល" if not maint else "🟢 បើកជួសជុល", "adm_toggle_maint")],
        [_btn("🖼️ ប្ដូររូបប្រូហ្វាល", "adm_set_logo"), _btn("🌄 ប្ដូររូបផ្ទាំងវេបសាយ", "adm_set_banner")],
        [_btn("✏️ ប្ដូរឈ្មោះ", "adm_set_name")],
        [_btn("➕ ដាក់ប្រាក់", "adm_add_bal"), _btn("➖ ដកប្រាក់", "adm_sub_bal")],
        [_btn("🚫 បេន", "adm_ban"), _btn("✅ ដោះបេន", "adm_unban")],
        [_btn("⬅️ ត្រឡប់ទំព័រដើម", "vb_home")],
    ]}
    st_txt = "🔴 បិទជួសជុល" if maint else "🟢 បើកធម្មតា"
    await _bot_api("sendMessage", {
        "chat_id": chat_id,
        "text": f"👑 <b>ផ្ទាំងគ្រប់គ្រងអេតមីន (ADMIN PANEL)</b>\nស្ថានភាព៖ {st_txt}",
        "parse_mode": "HTML",
        "reply_markup": kb,
    })


async def _send_admin_stats(chat_id: int) -> None:
    if not _is_admin_id(chat_id):
        return
    bot_users_cnt = len(store.get("bot_users", {}))
    banned_cnt = len(store.get("banned_users", []))
    web_users_cnt = len(store.get("users", {}))
    paid_orders = store.get("paid_orders", {})
    pending_orders = store.get("pending_orders", {})
    revenue = sum(float(o.get("amount", 0) or 0) for o in paid_orders.values() if isinstance(o, dict))
    api_cnt = len(store.get("api_keys", {}))
    active_srv = _active_process_count()
    text = (
        f"📊 <b>ស្ថិតិប្រព័ន្ធ ({_esc(_brand_title())})</b>\n\n"
        f"• អ្នកប្រើ Bot សរុប: <b>{bot_users_cnt}</b>\n"
        f"• អ្នកត្រូវបេន (Banned): <b>{banned_cnt}</b>\n"
        f"• គណនី Email វេបសាយ: <b>{web_users_cnt}</b>\n"
        f"• API Keys ដែលបានបង្កើត: <b>{api_cnt}</b>\n"
        f"• ការបញ្ជាទិញជោគជ័យ: <b>{len(paid_orders)}</b> (Pending: {len(pending_orders)})\n"
        f"• ចំណូលសរុប: <b>${revenue:.2f} USD</b>\n"
        f"• Server កំពុងរត់ផ្ទាល់: <b>{active_srv}</b>"
    )
    await _bot_api("sendMessage", {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "reply_markup": {"inline_keyboard": [[_btn("⬅️ ត្រឡប់ ADMIN", "adm_menu")]]}})


async def _send_admin_users(chat_id: int) -> None:
    if not _is_admin_id(chat_id):
        return
    lines = ["👥 <b>អ្នកប្រើប្រាស់ទាំងអស់៖</b>\n"]
    email_users = list(store.get("users", {}).values())
    if email_users:
        lines.append("<b>គណនី Email៖</b>")
        for u in email_users[:20]:
            lines.append(f"• {_esc(u.get('name', 'User'))} — <code>{_esc(u.get('email', ''))}</code>")
    bot_users = list(store.get("bot_users", {}).values())
    if bot_users:
        lines.append(f"\n<b>អ្នកប្រើ Telegram ({len(bot_users)})៖</b>")
        for u in bot_users[:25]:
            un = f" ({_esc(u.get('username'))})" if u.get("username") else ""
            bal = float(u.get("balance", 0.0) or 0.0)
            banned_tag = " 🚫" if _is_banned_id(u.get("id")) else ""
            lines.append(f"• {_esc(u.get('name', 'User'))}{un} — <code>{_esc(u.get('id'))}</code> · <b>${bal:.2f}</b>{banned_tag}")
    await _bot_api("sendMessage", {"chat_id": chat_id, "text": "\n".join(lines), "parse_mode": "HTML", "reply_markup": {"inline_keyboard": [[_btn("⬅️ ត្រឡប់ ADMIN", "adm_menu")]]}})


def _broadcast_copy_bg(admin_chat_id: int, from_chat_id: int, message_id: int) -> None:
    targets = [
        str(uid) for uid in store.get("bot_users", {}).keys()
        if not _is_banned_id(uid)
    ]
    ok_cnt = 0
    fail_cnt = 0
    for uid in targets:
        res = _bot_api_sync("copyMessage", {
            "chat_id": uid,
            "from_chat_id": from_chat_id,
            "message_id": message_id,
        })
        if res.get("ok"):
            ok_cnt += 1
        else:
            fail_cnt += 1
        time.sleep(0.05)
    _bot_api_sync("sendMessage", {
        "chat_id": admin_chat_id,
        "text": f"📢 ផ្ញើសារ (Broadcast) រួចរាល់!\n✅ ជោគជ័យ: {ok_cnt} នាក់\n❌ បរាជ័យ: {fail_cnt} នាក់",
    })


async def _save_tg_photo_locally(file_id: str, kind: str) -> str:
    """Download a Telegram photo safely on the server so BOT_TOKEN is never exposed."""
    token = (os.getenv("BOT_TOKEN", "") or BOT_TOKEN).strip()
    if not token or not file_id or kind not in ("logo", "banner"):
        return ""
    res = await _bot_api("getFile", {"file_id": file_id})
    fpath = (res.get("result") or {}).get("file_path", "")
    if not fpath:
        return ""
    tg_url = f"https://api.telegram.org/file/bot{token}/{fpath}"
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            r = await client.get(tg_url)
            if r.status_code != 200 or not r.content:
                return ""
            img_bytes = r.content
    except Exception:
        return ""
    # Determine mime type from extension
    ext = Path(fpath).suffix.lower()
    mime = "image/png" if ext == ".png" else "image/webp" if ext == ".webp" else "image/jpeg"
    media_dir = BASE_DIR / "data"
    media_dir.mkdir(parents=True, exist_ok=True)
    out_file = media_dir / f"site_{kind}.bin"
    try:
        out_file.write_bytes(img_bytes)
    except Exception:
        pass
    # Keep small backup in store so it survives disk cleanup (<= 2 MB)
    if len(img_bytes) <= 2 * 1024 * 1024:
        store.setdefault("settings", {})[f"{kind}Mime"] = mime
        store["settings"][f"{kind}B64"] = base64.b64encode(img_bytes).decode("ascii")
    ts = int(time.time())
    return f"/api/media/{kind}?v={ts}"


@app.get("/api/media/{kind}")
def serve_site_media(kind: str) -> Response:
    if kind not in ("logo", "banner"):
        raise HTTPException(status_code=404, detail="Not found")
    s = store.get("settings", {})
    mime = str(s.get(f"{kind}Mime") or "image/jpeg")
    media_file = BASE_DIR / "data" / f"site_{kind}.bin"
    if media_file.exists():
        return Response(
            content=media_file.read_bytes(),
            media_type=mime,
            headers={"Cache-Control": "public, max-age=60"},
        )
    b64 = str(s.get(f"{kind}B64") or "")
    if b64:
        try:
            raw = base64.b64decode(b64)
            return Response(
                content=raw,
                media_type=mime,
                headers={"Cache-Control": "public, max-age=60"},
            )
        except Exception:
            pass
    raise HTTPException(status_code=404, detail="No custom media uploaded yet")


# --- Real Public API v1 authenticated with User API Key (vbz_sk_...) ---
def _require_api_key(request: Request) -> Dict[str, Any]:
    auth = request.headers.get("Authorization", "").strip()
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else auth
    if not token:
        token = request.headers.get("X-API-Key", "").strip()
    if not token:
        token = (request.query_params.get("api_key") or request.query_params.get("key") or "").strip()
    if not token or token not in store.get("api_keys", {}):
        raise HTTPException(status_code=401, detail="Invalid or missing API Key. Get one in @VBZzzHostbot -> API Key.")
    return store["api_keys"][token]


def _build_api_balance_payload(rec: Dict[str, Any]) -> Dict[str, Any]:
    owner = str(rec.get("owner_id", ""))
    bal = round(float(_get_balance(owner)), 2)
    svc_cnt = sum(
        1 for o in store.get("paid_orders", {}).values()
        if isinstance(o, dict) and str(o.get("buyer_telegram_id", "")) == owner and o.get("purpose") != "topup"
    )
    return {
        "ok": True,
        "owner_id": owner,
        "telegram_id": owner,
        "owner_name": rec.get("owner_name") or "",
        "balance": bal,
        "balance_formatted": f"${bal:.2f}",
        "currency": "USD",
        "services_count": svc_cnt,
        "created_at": rec.get("created_at"),
    }


@app.get("/api/v1/plans")
def api_v1_plans(request: Request) -> Dict[str, Any]:
    _require_api_key(request)
    return {"ok": True, "plans": BOT_CATALOG}


@app.get("/api/v1/services")
def api_v1_services(request: Request) -> Dict[str, Any]:
    rec = _require_api_key(request)
    owner = str(rec.get("owner_id", ""))
    items = [
        {"id": pid, **o}
        for pid, o in store.get("paid_orders", {}).items()
        if isinstance(o, dict) and str(o.get("buyer_telegram_id", "")) == owner and o.get("purpose") != "topup"
    ]
    return {"ok": True, "services": items}


@app.get("/api/v1/balance")
@app.post("/api/v1/balance")
def api_v1_balance(request: Request) -> Dict[str, Any]:
    rec = _require_api_key(request)
    return _build_api_balance_payload(rec)


@app.get("/api/v1/account")
def api_v1_account(request: Request) -> Dict[str, Any]:
    rec = _require_api_key(request)
    return _build_api_balance_payload(rec)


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
        message_id = msg.get("message_id")
        text_val = str(msg.get("text", "")).strip()
        user_obj = msg.get("from") or {}
        if not chat_id:
            return JSONResponse({"ok": True})

        uid_s = str(chat_id)
        _ensure_bot_user(user_obj)

        # Handle shared phone contact
        if isinstance(msg.get("contact"), dict):
            phone = str(msg["contact"].get("phone_number", "")).strip()
            if phone:
                store["bot_users"][uid_s]["phone"] = phone
                save_store()
                await _bot_api("sendMessage", {
                    "chat_id": chat_id,
                    "text": f"✅ បានរក្សាទុកលេខទូរស័ព្ទ <code>{_esc(phone)}</code> រួចរាល់!",
                    "parse_mode": "HTML",
                    "reply_markup": {"remove_keyboard": True},
                })
                await _send_bot_home(chat_id, str(user_obj.get("first_name", "")))
            return JSONResponse({"ok": True})

        # Ban & Maintenance checks (Admin bypasses both)
        if not _is_admin_id(chat_id):
            if _is_banned_id(chat_id):
                await _bot_api("sendMessage", {"chat_id": chat_id, "text": "🚫 គណនីរបស់អ្នកត្រូវបានបិទ (Banned) ដោយអេតមីន។"})
                return JSONResponse({"ok": True})
            if store.get("settings", {}).get("maintenance", False):
                mmsg = store["settings"].get("maintenanceMsg", "🚨 ប្រព័ន្ធកំពុងបិទជួសជុលជាបណ្ដោះអាសន្ន សូមរង់ចាំអេតមីនបើកវិញ!")
                await _bot_api("sendMessage", {"chat_id": chat_id, "text": mmsg})
                return JSONResponse({"ok": True})

        # Handle interactive states
        st = BOT_STATES.get(uid_s)
        if st and not text_val.startswith("/start"):
            state_name = st.get("state", "")
            # User entering server name for purchase
            if state_name == "await_server_name" and text_val:
                BOT_STATES.pop(uid_s, None)
                cat = st["cat"]
                plan = _find_plan(cat, st["plan_key"])
                if not plan:
                    await _send_bot_plan_categories(chat_id)
                    return JSONResponse({"ok": True})
                srv_name = text_val[:40]
                bal = _get_balance(chat_id)
                price = round(float(plan["price"]), 2)
                BOT_STATES[uid_s] = {"state": "pending_buy", "cat": cat, "plan_key": plan["key"], "srv_name": srv_name}
                if bal >= price:
                    kb = {"inline_keyboard": [
                        [_btn(f"💰 បង់តាម សមតុល្យស្រាប់ (${price:.2f})", "vb_pay_bal")],
                        [_btn("⬅️ បោះបង់", "vb_plans")],
                    ]}
                else:
                    kb = {"inline_keyboard": [
                        [_btn(f"💳 បង់តាម ABA (${price:.2f})", "vb_pay_aba")],
                        [_btn("💰 Add Fund", "vb_addfund"), _btn("⬅️ បោះបង់", "vb_plans")],
                    ]}
                await _bot_api("sendMessage", {
                    "chat_id": chat_id,
                    "text": (
                        f"🖥️ <b>បញ្ជាក់ការទិញ Server</b>\n\n"
                        f"• ឈ្មោះ Server: <b>{_esc(srv_name)}</b>\n"
                        f"• ប្រភេទ: {_esc(cat)}\n"
                        f"• កញ្ចប់: <b>{_esc(plan['name'])}</b> ({_esc(plan['ram'])})\n"
                        f"• តម្លៃ: <b>${price:.2f} USD</b>\n"
                        f"• សមតុល្យបច្ចុប្បន្ន: <b>${bal:.2f} USD</b>"
                    ),
                    "parse_mode": "HTML",
                    "reply_markup": kb,
                })
                return JSONResponse({"ok": True})

            # Admin states
            if _is_admin_id(chat_id):
                if state_name == "adm_broadcast" and message_id:
                    BOT_STATES.pop(uid_s, None)
                    bc_txt = str(msg.get("text") or msg.get("caption") or "").strip()
                    if bc_txt:
                        _record_announcement(bc_txt, source="telegram_admin")
                    threading.Thread(target=_broadcast_copy_bg, args=(chat_id, chat_id, message_id), daemon=True).start()
                    await _bot_api("sendMessage", {"chat_id": chat_id, "text": "⏳ កំពុងផ្ញើសារទៅអ្នកប្រើទាំងអស់..."})
                    return JSONResponse({"ok": True})
                elif state_name == "adm_ban" and text_val:
                    BOT_STATES.pop(uid_s, None)
                    tid = text_val.strip()
                    if not _is_admin_id(tid):
                        banned = store.setdefault("banned_users", [])
                        if tid not in banned:
                            banned.append(tid)
                            save_store()
                    await _bot_api("sendMessage", {"chat_id": chat_id, "text": f"🚫 បានបេន User <code>{_esc(tid)}</code> រួចរាល់!", "parse_mode": "HTML"})
                    return JSONResponse({"ok": True})
                elif state_name == "adm_unban" and text_val:
                    BOT_STATES.pop(uid_s, None)
                    tid = text_val.strip()
                    banned = store.setdefault("banned_users", [])
                    if tid in banned:
                        banned.remove(tid)
                        save_store()
                    await _bot_api("sendMessage", {"chat_id": chat_id, "text": f"✅ បានដោះបេន User <code>{_esc(tid)}</code> រួចរាល់!", "parse_mode": "HTML"})
                    return JSONResponse({"ok": True})
                elif state_name == "adm_khqr" and text_val:
                    BOT_STATES.pop(uid_s, None)
                    parts = [p.strip() for p in text_val.split("|")]
                    if len(parts) >= 2:
                        store["settings"]["khqrBaseUrl"] = parts[0].rstrip("/")
                        store["settings"]["khqrApiKey"] = parts[1]
                        if len(parts) >= 3:
                            store["settings"]["khqrWebhookSecret"] = parts[2]
                        save_store()
                        await _bot_api("sendMessage", {"chat_id": chat_id, "text": "✅ បានកែប្រែ API KHQR រួចរាល់ (ទាំង Bot និង Website)!"})
                    else:
                        store["settings"]["khqrApiKey"] = text_val.strip()
                        save_store()
                        await _bot_api("sendMessage", {"chat_id": chat_id, "text": "✅ បានប្ដូរ KHQR_API_KEY រួចរាល់ (ទាំង Bot និង Website)!"})
                    return JSONResponse({"ok": True})
                elif state_name == "adm_set_logo":
                    BOT_STATES.pop(uid_s, None)
                    url = ""
                    if msg.get("photo"):
                        url = await _save_tg_photo_locally(msg["photo"][-1]["file_id"], "logo")
                    elif text_val.startswith("http"):
                        url = text_val.strip()
                    if url:
                        store["settings"]["logoUrl"] = url
                        save_store()
                        await _bot_api("sendMessage", {"chat_id": chat_id, "text": "✅ បានប្ដូររូបប្រូហ្វាលវេបសាយរួចរាល់!"})
                    else:
                        await _bot_api("sendMessage", {"chat_id": chat_id, "text": "⚠️ សូមផ្ញើរូបភាព ឬ លីង http/https!"})
                    return JSONResponse({"ok": True})
                elif state_name == "adm_set_banner":
                    BOT_STATES.pop(uid_s, None)
                    url = ""
                    if msg.get("photo"):
                        url = await _save_tg_photo_locally(msg["photo"][-1]["file_id"], "banner")
                    elif text_val.startswith("http"):
                        url = text_val.strip()
                    if url:
                        store["settings"]["bannerUrl"] = url
                        save_store()
                        await _bot_api("sendMessage", {"chat_id": chat_id, "text": "✅ បានប្ដូររូបផ្ទាំងវេបសាយរួចរាល់!"})
                    else:
                        await _bot_api("sendMessage", {"chat_id": chat_id, "text": "⚠️ សូមផ្ញើរូបភាព ឬ លីង http/https!"})
                    return JSONResponse({"ok": True})
                elif state_name == "adm_set_name" and text_val:
                    BOT_STATES.pop(uid_s, None)
                    parts = text_val.split(" ", 1)
                    store["settings"]["brandTop"] = parts[0].strip()
                    store["settings"]["brandSub"] = parts[1].strip() if len(parts) > 1 else ""
                    save_store()
                    await _bot_api("sendMessage", {"chat_id": chat_id, "text": f"✅ បានប្ដូរឈ្មោះវេបសាយទៅជា <b>{_esc(_brand_title())}</b>!", "parse_mode": "HTML"})
                    return JSONResponse({"ok": True})
                elif state_name in ("adm_add_bal", "adm_sub_bal") and text_val:
                    BOT_STATES.pop(uid_s, None)
                    parts = text_val.split()
                    if len(parts) != 2:
                        await _bot_api("sendMessage", {"chat_id": chat_id, "text": "⚠️ ទម្រង់ខុស! សូមផ្ញើ៖ <code>telegram_id ចំនួន</code>", "parse_mode": "HTML"})
                        return JSONResponse({"ok": True})
                    try:
                        tid = parts[0].strip()
                        amt = float(parts[1].strip())
                    except Exception:
                        await _bot_api("sendMessage", {"chat_id": chat_id, "text": "⚠️ ចំនួនទឹកប្រាក់មិនត្រឹមត្រូវ!"})
                        return JSONResponse({"ok": True})
                    delta = abs(amt) if state_name == "adm_add_bal" else -abs(amt)
                    new_bal = _adjust_balance(tid, delta)
                    word = "ដាក់ប្រាក់" if delta >= 0 else "ដកប្រាក់"
                    await _bot_api("sendMessage", {
                        "chat_id": chat_id,
                        "text": f"✅ បាន{word} <b>${abs(amt):.2f}</b> លើ ID <code>{_esc(tid)}</code>\n• សមតុល្យថ្មី: <b>${new_bal:.2f} USD</b>",
                        "parse_mode": "HTML",
                    })
                    return JSONResponse({"ok": True})

        if text_val.startswith("/start"):
            BOT_STATES.pop(uid_s, None)
            await _send_bot_home(chat_id, str(user_obj.get("first_name", "")))
        elif text_val.startswith("/admin") and _is_admin_id(chat_id):
            await _send_bot_admin_menu(chat_id)
        else:
            await _send_bot_home(chat_id, str(user_obj.get("first_name", "")))

    elif "callback_query" in update and isinstance(update["callback_query"], dict):
        cb = update["callback_query"]
        cb_id = str(cb.get("id", ""))
        cb_data = str(cb.get("data", ""))
        user_obj = cb.get("from") or {}
        msg = cb.get("message") or {}
        chat_id = (msg.get("chat") or {}).get("id") or user_obj.get("id")
        if not chat_id:
            return JSONResponse({"ok": True})
        uid_s = str(chat_id)
        _ensure_bot_user(user_obj)

        # Ban & Maintenance checks
        if not _is_admin_id(chat_id):
            if _is_banned_id(chat_id):
                await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": "🚫 អ្នកត្រូវបានបេន!", "show_alert": True})
                return JSONResponse({"ok": True})
            if store.get("settings", {}).get("maintenance", False):
                mmsg = store["settings"].get("maintenanceMsg", "🚨 ប្រព័ន្ធកំពុងបិទជួសជុល!")
                await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": mmsg[:180], "show_alert": True})
                return JSONResponse({"ok": True})

        if cb_data == "vb_home":
            BOT_STATES.pop(uid_s, None)
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_bot_home(chat_id, str(user_obj.get("first_name", "")))
        elif cb_data == "vb_account":
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_bot_account(chat_id, user_obj)
        elif cb_data == "vb_addfund":
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_bot_addfund(chat_id)
        elif cb_data.startswith("vb_topup:"):
            amt = float(cb_data.split(":", 1)[1])
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": "កំពុងបង្កើត KHQR..."})
            await _create_khqr_and_send(chat_id, amt, f"• ប្រភេទ: <b>Add Fund (ដាក់ប្រាក់)</b>", {"purpose": "topup", "server_name": "Topup", "buyer_name": str(user_obj.get("first_name", "User"))})
        elif cb_data == "vb_plans":
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_bot_plan_categories(chat_id)
        elif cb_data.startswith("vb_cat:"):
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_bot_cat_plans(chat_id, cb_data.split(":", 1)[1])
        elif cb_data.startswith("vb_pick:"):
            parts = cb_data.split(":", 2)
            if len(parts) == 3:
                BOT_STATES[uid_s] = {"state": "await_server_name", "cat": parts[1], "plan_key": parts[2]}
                await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
                await _bot_api("sendMessage", {
                    "chat_id": chat_id,
                    "text": "✏️ <b>សូមវាយបញ្ចូលឈ្មោះ Server ដែលបងចង់ដាក់៖</b>",
                    "parse_mode": "HTML",
                    "reply_markup": {"inline_keyboard": [[_btn("❌ បោះបង់", "vb_plans")]]},
                })
        elif cb_data == "vb_pay_bal":
            pb = BOT_STATES.pop(uid_s, None)
            if pb and pb.get("state") == "pending_buy":
                cat, plan_key, srv_name = pb["cat"], pb["plan_key"], pb["srv_name"]
                plan = _find_plan(cat, plan_key)
                if plan:
                    price = round(float(plan["price"]), 2)
                    bal = _get_balance(chat_id)
                    if bal >= price:
                        new_bal = _adjust_balance(chat_id, -price)
                        pid = "BAL-" + secrets.token_hex(5).upper()
                        paid_order = {
                            "id": pid,
                            "purpose": "hosting",
                            "amount": price,
                            "server_name": srv_name,
                            "category": cat,
                            "lang": plan.get("lang", "Python"),
                            "plan_name": plan["name"],
                            "months": 1,
                            "buyer_telegram_id": uid_s,
                            "buyer_name": str(user_obj.get("first_name", "User")),
                            "via": "telegram_balance",
                            "paid_at": now_utc(),
                        }
                        store["paid_orders"][pid] = paid_order
                        notify_order_paid(paid_order, pid)
                        save_store()
                        await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": "✅ ទិញជោគជ័យ!"})
                        await _bot_api("sendMessage", {
                            "chat_id": chat_id,
                            "text": (
                                f"✅ <b>ទិញ Server ជោគជ័យ!</b>\n\n"
                                f"• Server: <b>{_esc(srv_name)}</b>\n"
                                f"• កញ្ចប់: {_esc(cat)} — {_esc(plan['name'])}\n"
                                f"• សមតុល្យនៅសល់: <b>${new_bal:.2f} USD</b>\n"
                                f"• Ref: <code>{pid}</code>\n\n"
                                f"Server ត្រូវបានបញ្ចូលទៅវេបសាយរបស់បងរួចរាល់!"
                            ),
                            "parse_mode": "HTML",
                            "reply_markup": {"inline_keyboard": [[_btn("🚀 ចូលវេបសាយ", url=PUBLIC_WEB_URL)], [_btn("📦 My Service", "vb_services")]]},
                        })
                    else:
                        await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": "⚠️ សមតុល្យមិនគ្រប់គ្រាន់!", "show_alert": True})
        elif cb_data == "vb_pay_aba":
            pb = BOT_STATES.pop(uid_s, None)
            if pb and pb.get("state") == "pending_buy":
                cat, plan_key, srv_name = pb["cat"], pb["plan_key"], pb["srv_name"]
                plan = _find_plan(cat, plan_key)
                if plan:
                    await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": "កំពុងបង្កើត ABA KHQR..."})
                    await _create_khqr_and_send(
                        chat_id,
                        float(plan["price"]),
                        f"• Server: <b>{_esc(srv_name)}</b>\n• កញ្ចប់: <b>{_esc(cat)} — {_esc(plan['name'])}</b>",
                        {
                            "purpose": "hosting",
                            "server_name": srv_name,
                            "category": cat,
                            "lang": plan.get("lang", "Python"),
                            "plan_name": plan["name"],
                            "months": 1,
                            "buyer_name": str(user_obj.get("first_name", "User")),
                        },
                    )
        elif cb_data.startswith("vb_check:"):
            await _handle_bot_check(chat_id, cb_id, cb_data.split(":", 1)[1])
        elif cb_data == "vb_services":
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_bot_services(chat_id)
        elif cb_data == "vb_apikey:hide":
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_bot_api_key(chat_id, reveal=False)
        elif cb_data == "vb_apikey:show":
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_bot_api_key(chat_id, reveal=True)
        elif cb_data == "vb_apikey:reset":
            _create_user_api_key(uid_s, str(user_obj.get("first_name", "User")))
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": "✅ Reset API Key រួចរាល់!"})
            await _send_bot_api_key(chat_id, reveal=True)
        elif cb_data == "vb_api_docs":
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_bot_api_docs(chat_id)
        elif cb_data == "vb_login":
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_bot_login_info(chat_id, user_obj)
        elif cb_data == "vb_ask_phone":
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _bot_api("sendMessage", {
                "chat_id": chat_id,
                "text": "📱 សូមចុចប៊ូតុងខាងក្រោមដើម្បីចែករំលែកលេខទូរស័ព្ទរបស់បង៖",
                "reply_markup": {"keyboard": [[{"text": "📱 ផ្ញើលេខទូរស័ព្ទរបស់ខ្ញុំ", "request_contact": True}]], "resize_keyboard": True, "one_time_keyboard": True},
            })
        elif cb_data == "vb_setting":
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_bot_setting(chat_id)
        # --- ADMIN CALLBACKS (Locked to ADMIN_TELEGRAM_ID) ---
        elif cb_data == "adm_menu" and _is_admin_id(chat_id):
            BOT_STATES.pop(uid_s, None)
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_bot_admin_menu(chat_id)
        elif cb_data == "adm_stats" and _is_admin_id(chat_id):
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_admin_stats(chat_id)
        elif cb_data == "adm_users" and _is_admin_id(chat_id):
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _send_admin_users(chat_id)
        elif cb_data == "adm_toggle_maint" and _is_admin_id(chat_id):
            cur = bool(store.get("settings", {}).get("maintenance", False))
            store["settings"]["maintenance"] = not cur
            save_store()
            msg_t = "🔴 បានបិទជួសជុល (ទាំង Bot និង Website)" if not cur else "🟢 បានបើកដំណើរការឡើងវិញ!"
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id, "text": msg_t, "show_alert": True})
            await _send_bot_admin_menu(chat_id)
        elif cb_data in ("adm_broadcast", "adm_khqr", "adm_set_logo", "adm_set_banner", "adm_set_name", "adm_add_bal", "adm_sub_bal", "adm_ban", "adm_unban") and _is_admin_id(chat_id):
            prompts = {
                "adm_broadcast": "📢 សូមផ្ញើសារដែលចង់ផ្សាយទៅ User ទាំងអស់ (អក្សរ, រូប, វីដេអូ, Voice, File បានទាំងអស់)៖",
                "adm_khqr": "💳 សូមផ្ញើ API KHQR ថ្មី៖\nទម្រង់: <code>https://khqrpay.site|API_KEY|WEBHOOK_SECRET</code>\n(ឬផ្ញើតែ API_KEY ផ្ទាល់ក៏បាន)",
                "adm_set_logo": "🖼️ សូមផ្ញើ <b>រូបភាព</b> ឬ <b>លីង URL</b> សម្រាប់ប្ដូររូបប្រូហ្វាលវេបសាយ៖",
                "adm_set_banner": "🌄 សូមផ្ញើ <b>រូបភាព</b> ឬ <b>លីង URL</b> សម្រាប់ប្ដូររូបផ្ទាំងវេបសាយ៖",
                "adm_set_name": "✏️ សូមផ្ញើឈ្មោះវេបសាយថ្មី (ឧទាហរណ៍៖ <code>VBZZ ANGKOR</code>)៖",
                "adm_add_bal": "➕ សូមផ្ញើ ID និងចំនួនប្រាក់៖ <code>telegram_id ចំនួន</code>\n(ឧ៖ <code>123456789 5.00</code>)",
                "adm_sub_bal": "➖ សូមផ្ញើ ID និងចំនួនប្រាក់ត្រូវដក៖ <code>telegram_id ចំនួន</code>\n(ឧ៖ <code>123456789 2.00</code>)",
                "adm_ban": "🚫 សូមផ្ញើ Telegram ID ដែលចង់បេន៖",
                "adm_unban": "✅ សូមផ្ញើ Telegram ID ដែលចង់ដោះបេន៖",
            }
            BOT_STATES[uid_s] = {"state": cb_data}
            await _bot_api("answerCallbackQuery", {"callback_query_id": cb_id})
            await _bot_api("sendMessage", {
                "chat_id": chat_id,
                "text": prompts[cb_data],
                "parse_mode": "HTML",
                "reply_markup": {"inline_keyboard": [[_btn("❌ បោះបង់", "adm_menu")]]},
            })

    return JSONResponse({"ok": True})

def _order_belongs_to_user(order: Dict[str, Any], user: Dict[str, Any]) -> bool:
    if not isinstance(order, dict) or order.get("purpose") == "topup":
        return False
    uid = str(user.get("telegramId", "")).strip()
    u_email = str(user.get("email", "")).strip().lower()
    u_name = str(user.get("username", "")).strip().lstrip("@").lower()
    o_tg = str(order.get("buyer_telegram_id", "")).strip()
    o_email = str(order.get("buyer_email", "")).strip().lower()
    o_owner = str(order.get("owner", "")).strip().lower()
    if uid and o_tg and uid == o_tg:
        return True
    if u_email and o_email and u_email == o_email:
        return True
    if u_email and o_owner and u_email == o_owner:
        return True
    if uid and o_owner and uid.lower() == o_owner:
        return True
    if u_name and o_owner and u_name == o_owner.lstrip("@"):
        return True
    # Also match if email user record links to this telegramId
    if u_email and o_tg and o_tg.isdigit():
        u_rec = store.get("users", {}).get(u_email)
        if isinstance(u_rec, dict) and str(u_rec.get("telegramId", "")).strip() == o_tg:
            return True
    return False


@app.get("/api/user/orders")
def user_orders(request: Request) -> Dict[str, Any]:
    user = require_user(request)
    items = [
        {"id": pid, **o}
        for pid, o in store.get("paid_orders", {}).items()
        if _order_belongs_to_user(o, user)
    ]
    return {"ok": True, "orders": items}


@app.get("/api/admin/servers")
def admin_list_servers(request: Request) -> Dict[str, Any]:
    require_admin(request)
    items = [
        {"id": pid, **o}
        for pid, o in store.get("paid_orders", {}).items()
        if isinstance(o, dict) and o.get("purpose") != "topup"
    ]
    return {"ok": True, "servers": items}


@app.post("/api/admin/servers/create")
async def admin_create_server(request: Request) -> Dict[str, Any]:
    require_admin(request)
    body = await request.json()
    raw_owner = str(body.get("owner", "")).strip()
    if not raw_owner:
        raise HTTPException(status_code=400, detail="Please provide a Gmail or Telegram ID.")
    lang = str(body.get("lang", "Python")).strip() or "Python"
    name = str(body.get("name", "")).strip() or f"{lang.lower()}-{secrets.token_hex(2)}"
    plan_name = str(body.get("planName", "Standard")).strip() or "Standard"
    ram = str(body.get("ram", "512MB")).strip()
    cpu = str(body.get("cpu", "100%")).strip()
    disk = str(body.get("disk", "5GB")).strip()
    price = round(float(body.get("price", 0.0) or 0.0), 2)
    months = max(1, int(body.get("months", 1) or 1))

    buyer_email = ""
    buyer_tg = ""
    buyer_name = raw_owner

    if "@" in raw_owner:
        buyer_email = raw_owner.lower()
        # Lookup matching email user in store["users"]
        u_rec = store.get("users", {}).get(buyer_email)
        if isinstance(u_rec, dict):
            buyer_name = str(u_rec.get("name") or raw_owner)
            if u_rec.get("telegramId") and str(u_rec.get("telegramId")).isdigit():
                buyer_tg = str(u_rec.get("telegramId"))
    elif raw_owner.isdigit():
        buyer_tg = raw_owner
        bu = store.get("bot_users", {}).get(buyer_tg)
        if isinstance(bu, dict):
            buyer_name = str(bu.get("name") or raw_owner)
            if bu.get("email"):
                buyer_email = str(bu.get("email")).strip().lower()
        # Check if any email user has this telegramId
        if not buyer_email:
            for eu in store.get("users", {}).values():
                if isinstance(eu, dict) and str(eu.get("telegramId", "")).strip() == buyer_tg and eu.get("email"):
                    buyer_email = str(eu.get("email")).strip().lower()
                    break
    else:
        # Try username match in bot_users
        q = raw_owner.lstrip("@").lower()
        for uid_k, bu in store.get("bot_users", {}).items():
            if isinstance(bu, dict) and str(bu.get("username", "")).lstrip("@").lower() == q:
                buyer_tg = str(uid_k)
                buyer_name = str(bu.get("name") or raw_owner)
                break

    pid = str(body.get("id") or f"ADM-{int(time.time())}-{secrets.token_hex(2).upper()}").strip()
    now_ts = time.time()
    exp_ts = now_ts + (months * 30 * 86400)
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc).strftime("%Y-%m-%d")

    order_rec = {
        "id": pid,
        "purpose": "hosting",
        "amount": price,
        "server_name": name,
        "lang": lang,
        "plan_name": plan_name,
        "ram": ram,
        "cpu": cpu,
        "disk": disk,
        "months": months,
        "owner": buyer_email or buyer_tg or buyer_name,
        "buyer_name": buyer_name,
        "buyer_email": buyer_email,
        "buyer_telegram_id": buyer_tg,
        "expires_at": expires_at,
        "expires_ts": exp_ts,
        "via": "admin_panel",
        "paid_at": now_utc(),
    }
    store.setdefault("paid_orders", {})[pid] = order_rec
    save_store()

    # Notify customer on Telegram if we know their Telegram ID
    if buyer_tg and buyer_tg.isdigit():
        try:
            await _bot_api("sendMessage", {
                "chat_id": int(buyer_tg),
                "text": (
                    f"🎉 <b>អេតមីនបានបង្កើត Server ឱ្យបងរួចរាល់!</b>\n\n"
                    f"• ឈ្មោះ Server: <b>{_esc(name)}</b>\n"
                    f"• ប្រភេទ: {_esc(lang)} · {_esc(plan_name)}\n"
                    f"• ផុតកំណត់: <b>{expires_at}</b>\n\n"
                    f"សូមចូលវេបសាយ <b>My Services</b> ដើម្បីចាប់ផ្ដើមប្រើប្រាស់!"
                ),
                "parse_mode": "HTML",
                "reply_markup": {"inline_keyboard": [[_btn("🚀 ចូលវេបសាយ", url=PUBLIC_WEB_URL)]]},
            })
        except Exception:
            pass

    return {"ok": True, "server": order_rec}


@app.post("/api/admin/servers/delete")
async def admin_delete_server(request: Request) -> Dict[str, Any]:
    require_admin(request)
    body = await request.json()
    sid = str(body.get("id", "")).strip()
    owner_q = str(body.get("owner", "")).strip().lower()
    orders = store.setdefault("paid_orders", {})
    removed = 0
    if sid and sid in orders:
        orders.pop(sid, None)
        removed = 1
    elif owner_q:
        to_del = [
            k for k, o in orders.items()
            if isinstance(o, dict) and (
                owner_q in str(o.get("buyer_email", "")).lower()
                or owner_q == str(o.get("buyer_telegram_id", "")).lower()
                or owner_q in str(o.get("owner", "")).lower()
                or owner_q in str(o.get("server_name", "")).lower()
            )
        ]
        for k in to_del:
            orders.pop(k, None)
            removed += 1
    if removed:
        save_store()
    return {"ok": True, "removed": removed}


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
        "brandTop", "brandSub", "logoUrl", "bannerUrl", "announcement",
        "maintenance", "maintenanceMsg", "abaEnabled",
        "khqrBaseUrl", "khqrApiKey", "khqrWebhookSecret",
    )
    prev_ann = str(store["settings"].get("announcement", "")).strip()
    for k in allowed:
        if k in body:
            store["settings"][k] = body[k]
    new_ann = str(store["settings"].get("announcement", "")).strip()
    if "announcement" in body and new_ann and new_ann != prev_ann:
        _record_announcement(new_ann, source="web_admin")
    else:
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
