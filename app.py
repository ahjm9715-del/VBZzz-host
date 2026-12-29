import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static" if (BASE_DIR / "static" / "index.html").exists() else BASE_DIR
DATA_FILE = BASE_DIR / "runtime_state.json"

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
SESSION_SECRET = os.getenv("SESSION_SECRET", "").strip() or secrets.token_hex(32)
TELEGRAM_BOT_USERNAME = os.getenv("TELEGRAM_BOT_USERNAME", "VBZzzHostbot").strip()
ADMIN_TELEGRAM_ID = os.getenv("ADMIN_TELEGRAM_ID", "7071233939").strip()

COOKIE_NAME = "vbzzz_session"
SESSION_MAX_AGE = 60 * 60 * 24 * 7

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
        "maintenanceMsg": "ប្រព័ន្ធកំពុងបិទជួសជុលបណ្ដោះអាសន្ន សូមរង់ចាំបន្តិច។",
        "abaEnabled": True,
        "khqrBaseUrl": os.getenv("KHQR_BASE_URL", "https://khqrpay.site").strip().rstrip("/"),
        "khqrApiKey": os.getenv("KHQR_API_KEY", "").strip(),
        "khqrWebhookSecret": os.getenv("KHQR_WEBHOOK_SECRET", "").strip(),
    },
    "pending_orders": {},
    "paid_orders": {},
    "error_logs": [],
    "webhook_logs": [],
    "seen_deliveries": [],
}


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def load_store() -> Dict[str, Any]:
    if DATA_FILE.exists():
        try:
            data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                merged = json.loads(json.dumps(DEFAULT_STATE))
                if isinstance(data.get("settings"), dict):
                    merged["settings"].update(data["settings"])
                for k in ("pending_orders", "paid_orders"):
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
    if pid:
        store["pending_orders"][pid] = {
            "id": pid,
            "amount": round(amount, 2),
            "server_name": str(body.get("server_name", "")),
            "lang": str(body.get("lang", "")),
            "plan_name": str(body.get("plan_name", "")),
            "months": int(body.get("months", 1)),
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
        store["paid_orders"][id] = {**store["pending_orders"].pop(id), "paid_at": now_utc()}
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
        store["paid_orders"][pid] = {**store["pending_orders"].pop(pid), "paid_at": now_utc(), "via": "webhook"}
    save_store()
    return JSONResponse({"ok": True})


# --- Admin Settings (Telegram ID 7071233939 ONLY) ---
@app.get("/api/admin/settings")
def admin_get_settings(request: Request) -> Dict[str, Any]:
    require_admin(request)
    s = dict(store["settings"])
    # Mask secret keys in GET response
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
