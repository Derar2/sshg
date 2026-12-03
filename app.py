import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

app = FastAPI(title="SSHG Server & Admin", version="1.3.0")

DEFAULT_RAW_KEY = os.getenv("RAW_KEY", "Riyadh")
USE_SHA256_KEY = os.getenv("USE_SHA256_KEY", "false").lower() == "true"


def build_encryption_key_like_app(seed: str) -> str:
  """يحاكي _buildEncryptionKey (0x32cf0c): عكس النص + بادئة 'hahahah' حتى >= 32 + أول 64 حرفاً."""
  s = str(seed or "")[::-1]
  while len(s) < 32:
    s = "hahahah" + s
  return s[:64]


def derive_aes_key(
    raw_key: str, use_sha256: bool = False, auto_build_key: bool = True
) -> bytes:
  key_str = build_encryption_key_like_app(raw_key) if auto_build_key else raw_key
  if use_sha256:
    return hashlib.sha256(key_str.encode("utf-8")).digest()
  key_bytes = key_str.encode("utf-8")
  if len(key_bytes) < 32:
    key_bytes = key_bytes.ljust(32, b"\x00")
  return key_bytes[:32]


SERVER_STATE: Dict[str, Any] = {
    "raw_key": DEFAULT_RAW_KEY,
    "use_sha256_key": USE_SHA256_KEY,
    "auto_build_key": True,
    "bypass_validation": True,
    "default_lat": 24.7136,
    "default_lng": 46.6753,
    "default_status": True,
    "default_location_name": "Riyadh",
    "default_message": "Verified",
    "prefix_bytes": 32,
    "codes": {
        "504238": {
            "active": True,
            "lat": 24.7136,
            "lng": 46.6753,
            "location_name": "Riyadh",
            "message": "Verified",
        }
    },
    "logs": [],
}


def record_log(
    method: str, path: str, payload: Any, result_summary: str
) -> None:
  SERVER_STATE["logs"].insert(
      0,
      {
          "time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
          "method": method,
          "path": path,
          "payload": payload,
          "result": result_summary,
      },
  )
  SERVER_STATE["logs"] = SERVER_STATE["logs"][:100]


def encrypt_payload(data: dict, key_seed: Optional[str] = None) -> str:
  seed = key_seed if key_seed is not None else SERVER_STATE["raw_key"]
  aes_key = derive_aes_key(
      seed,
      use_sha256=SERVER_STATE["use_sha256_key"],
      auto_build_key=SERVER_STATE["auto_build_key"],
  )
  raw_json = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode(
      "utf-8"
  )

  padder = padding.PKCS7(128).padder()
  padded_data = padder.update(raw_json) + padder.finalize()

  iv = os.urandom(16)
  cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
  encryptor = cipher.encryptor()
  ciphertext = encryptor.update(padded_data) + encryptor.finalize()

  prefix = b"\x00" * max(0, int(SERVER_STATE["prefix_bytes"]))
  full_blob = prefix + iv + ciphertext
  return base64.b64encode(full_blob).decode("ascii")


class CodeEntry(BaseModel):
  code: str
  active: bool = True
  lat: float = 24.7136
  lng: float = 46.6753
  location_name: str = "Riyadh"
  message: str = "Verified"


class SettingsUpdate(BaseModel):
  raw_key: Optional[str] = None
  use_sha256_key: Optional[bool] = None
  auto_build_key: Optional[bool] = None
  bypass_validation: Optional[bool] = None
  default_lat: Optional[float] = None
  default_lng: Optional[float] = None
  default_status: Optional[bool] = None
  default_location_name: Optional[str] = None
  default_message: Optional[str] = None
  prefix_bytes: Optional[int] = None


def _extract_code_from_body(body: Dict[str, Any]) -> str:
  for key in (
      "code",
      "financial_number",
      "financialNumber",
      "number",
      "pin",
      "serial",
  ):
    val = body.get(key)
    if val is not None and str(val).strip() != "":
      return str(val).strip()
  return "504238"


def _extract_float(body: Dict[str, Any], keys: tuple, fallback: float) -> float:
  for k in keys:
    if k in body and body[k] is not None:
      try:
        return float(body[k])
      except (TypeError, ValueError):
        pass
  return float(fallback)


@app.post("/verify")
@app.post("/check")
@app.post("/activate")
async def verify_endpoint(request: Request):
  try:
    raw_body = await request.json()
    body = raw_body if isinstance(raw_body, dict) else {}
  except Exception:
    body = {}

  code_val = _extract_code_from_body(body)
  code_cfg = SERVER_STATE["codes"].get(code_val)

  if SERVER_STATE["bypass_validation"]:
    is_active = True
  elif code_cfg is not None:
    is_active = bool(code_cfg.get("active", True))
  else:
    is_active = bool(SERVER_STATE["default_status"])

  base_lat = (
      code_cfg["lat"]
      if (code_cfg and "lat" in code_cfg)
      else SERVER_STATE["default_lat"]
  )
  base_lng = (
      code_cfg["lng"]
      if (code_cfg and "lng" in code_cfg)
      else SERVER_STATE["default_lng"]
  )
  base_loc = (
      code_cfg.get("location_name")
      if code_cfg
      else SERVER_STATE["default_location_name"]
  )
  base_msg = (
      code_cfg.get("message") if code_cfg else SERVER_STATE["default_message"]
  )

  lat = _extract_float(body, ("lat", "latitude"), base_lat)
  lng = _extract_float(body, ("lng", "longitude"), base_lng)
  loc_name = str(body.get("location_name") or base_loc or "Riyadh")
  msg = str(body.get("message") or base_msg or "Verified")

  inner_payload = {
      "location_name": loc_name,
      "lat": lat,
      "lng": lng,
      "message": msg,
      "status": is_active,
      "valid": is_active,
  }

  encrypted_b64 = encrypt_payload(inner_payload, key_seed=SERVER_STATE["raw_key"])
  record_log(
      "POST",
      request.url.path,
      body,
      f"code={code_val}, active={is_active}, loc={loc_name}, lat={lat}, lng={lng}",
  )

  return {
      "success": is_active,
      "data": encrypted_b64,
  }


@app.get("/api/admin/state")
def get_admin_state():
  computed_key = build_encryption_key_like_app(SERVER_STATE["raw_key"])
  return {**SERVER_STATE, "computed_key_preview": computed_key}


@app.post("/api/admin/settings")
def update_settings(cfg: SettingsUpdate):
  if cfg.raw_key is not None:
    SERVER_STATE["raw_key"] = cfg.raw_key
  if cfg.use_sha256_key is not None:
    SERVER_STATE["use_sha256_key"] = cfg.use_sha256_key
  if cfg.auto_build_key is not None:
    SERVER_STATE["auto_build_key"] = cfg.auto_build_key
  if cfg.bypass_validation is not None:
    SERVER_STATE["bypass_validation"] = cfg.bypass_validation
  if cfg.default_lat is not None:
    SERVER_STATE["default_lat"] = cfg.default_lat
  if cfg.default_lng is not None:
    SERVER_STATE["default_lng"] = cfg.default_lng
  if cfg.default_status is not None:
    SERVER_STATE["default_status"] = cfg.default_status
  if cfg.default_location_name is not None:
    SERVER_STATE["default_location_name"] = cfg.default_location_name
  if cfg.default_message is not None:
    SERVER_STATE["default_message"] = cfg.default_message
  if cfg.prefix_bytes is not None:
    SERVER_STATE["prefix_bytes"] = max(0, int(cfg.prefix_bytes))
  record_log("POST", "/api/admin/settings", cfg.model_dump(), "Settings updated")
  return {"ok": True, "state": get_admin_state()}


@app.post("/api/admin/codes")
def upsert_code(entry: CodeEntry):
  key = entry.code.strip()
  if not key:
    raise HTTPException(status_code=400, detail="Code cannot be empty")
  SERVER_STATE["codes"][key] = {
      "active": entry.active,
      "lat": entry.lat,
      "lng": entry.lng,
      "location_name": entry.location_name,
      "message": entry.message,
  }
  record_log("POST", "/api/admin/codes", entry.model_dump(), f"Saved code {key}")
  return {"ok": True, "codes": SERVER_STATE["codes"]}


@app.delete("/api/admin/codes/{code}")
def delete_code(code: str):
  if code in SERVER_STATE["codes"]:
    del SERVER_STATE["codes"][code]
    record_log("DELETE", f"/api/admin/codes/{code}", {}, f"Deleted {code}")
  return {"ok": True, "codes": SERVER_STATE["codes"]}


@app.post("/api/admin/clear-logs")
def clear_logs():
  SERVER_STATE["logs"] = []
  return {"ok": True}


@app.post("/api/admin/test-encrypt")
def test_encrypt(payload: Dict[str, Any]):
  b64 = encrypt_payload(payload, key_seed=SERVER_STATE["raw_key"])
  raw = base64.b64decode(b64)
  after_prefix = raw[int(SERVER_STATE["prefix_bytes"]) :]
  iv = after_prefix[:16]
  ct = after_prefix[16:]
  return {
      "computed_key": build_encryption_key_like_app(SERVER_STATE["raw_key"]),
      "outer_preview": {"success": True, "data": b64},
      "total_decoded_bytes": len(raw),
      "iv_bytes": len(iv),
      "ciphertext_bytes": len(ct),
      "mod_16": len(ct) % 16,
  }


ADMIN_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>لوحة تحكم الخادم - SSHG Admin</title>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body { margin: 0; background: #0f172a; color: #e2e8f0; padding: 20px; }
    .container { max-width: 1120px; margin: auto; }
    .header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 20px; border-bottom: 1px solid #334155; padding-bottom: 12px; }
    .badge { background: #1e293b; border: 1px solid #38bdf8; color: #7dd3fc; padding: 6px 12px; border-radius: 8px; font-size: 13px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(330px, 1fr)); gap: 16px; margin-bottom: 20px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 16px; }
    h2 { margin: 0 0 12px 0; font-size: 18px; color: #38bdf8; }
    label { display: block; font-size: 13px; color: #94a3b8; margin-top: 10px; margin-bottom: 4px; }
    input, select { width: 100%; padding: 9px 11px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 14px; }
    .row { display: flex; gap: 10px; }
    .row > div { flex: 1; }
    button { margin-top: 14px; padding: 10px 16px; border-radius: 8px; border: none; background: #0284c7; color: white; font-weight: 600; cursor: pointer; }
    button:hover { background: #0369a1; }
    button.danger { background: #dc2626; }
    button.danger:hover { background: #b91c1c; }
    button.secondary { background: #334155; }
    button.secondary:hover { background: #475569; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
    th, td { border-bottom: 1px solid #334155; padding: 8px; text-align: right; }
    th { color: #94a3b8; }
    .pill-ok { color: #4ade80; font-weight: 600; }
    .pill-off { color: #f87171; font-weight: 600; }
    pre { background: #0b1120; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 12px; color: #a5f3fc; border: 1px solid #1e293b; }
    .toast { position: fixed; bottom: 20px; left: 20px; background: #16a34a; color: white; padding: 10px 16px; border-radius: 8px; display: none; font-size: 14px; z-index: 99; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1 style="margin:0;font-size:22px;">لوحة إدارة الخادم — SSHG</h1>
        <div style="font-size:13px;color:#94a3b8;">إدارة التشفير، الأكواد المالية، الإحداثيات، وسجل الطلبات</div>
      </div>
      <div class="badge">https://sshg.onrender.com/admin</div>
    </div>

    <div class="grid">
      <div class="card">
        <h2>إعدادات التشفير والافتراضيات</h2>
        <label>المفتاح / المدخل الأساسي (RAW_KEY)</label>
        <input id="raw_key" type="text" />

        <div class="row">
          <div>
            <label>تطبيق منطق _buildEncryptionKey</label>
            <select id="auto_build_key">
              <option value="true">نعم (عكس + hahahah + 64)</option>
              <option value="false">لا (استخدام RAW_KEY كما هو)</option>
            </select>
          </div>
          <div>
            <label>اشتقاق SHA-256</label>
            <select id="use_sha256_key">
              <option value="false">لا (مباشر 32 بايت)</option>
              <option value="true">نعم (SHA-256)</option>
            </select>
          </div>
        </div>

        <div class="row">
          <div>
            <label>حجم البادئة (Prefix Bytes)</label>
            <input id="prefix_bytes" type="number" min="0" max="256" />
          </div>
          <div>
            <label>تجاوز التحقق لأي كود (Bypass)</label>
            <select id="bypass_validation">
              <option value="true">مفعل (قبول أي رقم مالي)</option>
              <option value="false">معطل (حسب قائمة الأكواد)</option>
            </select>
          </div>
        </div>

        <div class="row">
          <div>
            <label>خط العرض الافتراضي (Lat)</label>
            <input id="default_lat" type="number" step="any" />
          </div>
          <div>
            <label>خط الطول الافتراضي (Lng)</label>
            <input id="default_lng" type="number" step="any" />
          </div>
        </div>

        <div class="row">
          <div>
            <label>اسم الموقع الافتراضي (location_name)</label>
            <input id="default_location_name" type="text" />
          </div>
          <div>
            <label>الرسالة الافتراضية (message)</label>
            <input id="default_message" type="text" />
          </div>
        </div>

        <label>حالة النجاح الافتراضية (success)</label>
        <select id="default_status">
          <option value="true">مفعل (true)</option>
          <option value="false">معطل (false)</option>
        </select>

        <button onclick="saveSettings()">حفظ الإعدادات</button>
      </div>

      <div class="card">
        <h2>إضافة / تحديث رقم مالي أو كود</h2>
        <label>الرقم المالي / الكود</label>
        <input id="code_input" type="text" placeholder="مثال: 504238" />

        <div class="row">
          <div>
            <label>خط العرض (Lat)</label>
            <input id="code_lat" type="number" step="any" value="24.7136" />
          </div>
          <div>
            <label>خط الطول (Lng)</label>
            <input id="code_lng" type="number" step="any" value="46.6753" />
          </div>
        </div>

        <div class="row">
          <div>
            <label>اسم الموقع (location_name)</label>
            <input id="code_location_name" type="text" value="Riyadh" />
          </div>
          <div>
            <label>الحالة</label>
            <select id="code_active">
              <option value="true">نشط (true)</option>
              <option value="false">غير نشط (false)</option>
            </select>
          </div>
        </div>

        <label>الرسالة (message)</label>
        <input id="code_message" type="text" value="Verified" />

        <button onclick="saveCode()">حفظ الكود</button>

        <h2 style="margin-top:20px;">اختبار التشفير ومضاعفات 16 بايت</h2>
        <button class="secondary" onclick="runEncryptTest()">توليد وفحص حزمة اختبار</button>
        <pre id="test_output">اضغط لتوليد حزمة اختبار وفحص أطوال البايتات...</pre>
      </div>
    </div>

    <div class="card" style="margin-bottom:20px;">
      <h2>الأكواد المسجلة</h2>
      <table>
        <thead>
          <tr>
            <th>الكود</th>
            <th>الحالة</th>
            <th>الإحداثيات (Lat, Lng)</th>
            <th>اسم الموقع</th>
            <th>الرسالة</th>
            <th>إجراء</th>
          </tr>
        </thead>
        <tbody id="codes_table"></tbody>
      </table>
    </div>

    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <h2 style="margin:0;">سجل الطلبات الأخيرة</h2>
        <div style="display:flex;gap:8px;">
          <button class="secondary" style="margin:0;" onclick="loadState()">تحديث</button>
          <button class="danger" style="margin:0;" onclick="clearLogs()">مسح السجل</button>
        </div>
      </div>
      <table>
        <thead>
          <tr>
            <th>الوقت</th>
            <th>المسار</th>
            <th>البيانات المرسلة</th>
            <th>النتيجة</th>
          </tr>
        </thead>
        <tbody id="logs_table"></tbody>
      </table>
    </div>
  </div>

  <div class="toast" id="toast">تم الحفظ بنجاح</div>

  <script>
    function showToast(msg = "تم الحفظ بنجاح") {
      const t = document.getElementById("toast");
      t.textContent = msg;
      t.style.display = "block";
      setTimeout(() => { t.style.display = "none"; }, 2200);
    }

    async function loadState() {
      const res = await fetch("/api/admin/state");
      const data = await res.json();

      document.getElementById("raw_key").value = data.raw_key;
      document.getElementById("auto_build_key").value = String(data.auto_build_key ?? true);
      document.getElementById("use_sha256_key").value = String(data.use_sha256_key);
      document.getElementById("bypass_validation").value = String(data.bypass_validation ?? true);
      document.getElementById("prefix_bytes").value = data.prefix_bytes;
      document.getElementById("default_lat").value = data.default_lat;
      document.getElementById("default_lng").value = data.default_lng;
      document.getElementById("default_location_name").value = data.default_location_name || "Riyadh";
      document.getElementById("default_status").value = String(data.default_status);
      document.getElementById("default_message").value = data.default_message;

      const codesBody = document.getElementById("codes_table");
      codesBody.innerHTML = "";
      for (const [code, info] of Object.entries(data.codes)) {
        codesBody.innerHTML += `
          <tr>
            <td><strong>${code}</strong></td>
            <td class="${info.active ? 'pill-ok' : 'pill-off'}">${info.active ? 'نشط' : 'معطل'}</td>
            <td>${info.lat}, ${info.lng}</td>
            <td>${info.location_name || '-'}</td>
            <td>${info.message}</td>
            <td><button class="danger" style="margin:0;padding:5px 10px;" onclick="deleteCode('${code}')">حذف</button></td>
          </tr>
        `;
      }

      const logsBody = document.getElementById("logs_table");
      logsBody.innerHTML = "";
      for (const item of data.logs) {
        logsBody.innerHTML += `
          <tr>
            <td>${item.time}</td>
            <td><code>${item.path}</code></td>
            <td><code>${JSON.stringify(item.payload)}</code></td>
            <td>${item.result}</td>
          </tr>
        `;
      }
    }

    async function saveSettings() {
      const body = {
        raw_key: document.getElementById("raw_key").value,
        auto_build_key: document.getElementById("auto_build_key").value === "true",
        use_sha256_key: document.getElementById("use_sha256_key").value === "true",
        bypass_validation: document.getElementById("bypass_validation").value === "true",
        prefix_bytes: parseInt(document.getElementById("prefix_bytes").value || "32", 10),
        default_lat: parseFloat(document.getElementById("default_lat").value),
        default_lng: parseFloat(document.getElementById("default_lng").value),
        default_location_name: document.getElementById("default_location_name").value,
        default_status: document.getElementById("default_status").value === "true",
        default_message: document.getElementById("default_message").value
      };
      await fetch("/api/admin/settings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      });
      showToast("تم حفظ الإعدادات");
      loadState();
    }

    async function saveCode() {
      const body = {
        code: document.getElementById("code_input").value.trim(),
        lat: parseFloat(document.getElementById("code_lat").value),
        lng: parseFloat(document.getElementById("code_lng").value),
        location_name: document.getElementById("code_location_name").value,
        active: document.getElementById("code_active").value === "true",
        message: document.getElementById("code_message").value
      };
      const res = await fetch("/api/admin/codes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      });
      if (res.ok) {
        showToast("تم حفظ الكود");
        loadState();
      }
    }

    async function deleteCode(code) {
      await fetch(`/api/admin/codes/${encodeURIComponent(code)}`, { method: "DELETE" });
      showToast("تم حذف الكود");
      loadState();
    }

    async function clearLogs() {
      await fetch("/api/admin/clear-logs", { method: "POST" });
      showToast("تم مسح السجل");
      loadState();
    }

    async function runEncryptTest() {
      const sample = {
        location_name: document.getElementById("code_location_name").value || "Riyadh",
        lat: parseFloat(document.getElementById("code_lat").value) || 24.7136,
        lng: parseFloat(document.getElementById("code_lng").value) || 46.6753,
        message: document.getElementById("code_message").value || "Verified",
        status: true,
        valid: true
      };
      const res = await fetch("/api/admin/test-encrypt", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(sample)
      });
      const out = await res.json();
      document.getElementById("test_output").textContent = JSON.stringify(out, null, 2);
    }

    loadState();
  </script>
</body>
</html>
"""


@app.get("/admin", response_class=HTMLResponse)
def admin_dashboard():
  return ADMIN_HTML


@app.get("/health")
def health():
  return JSONResponse({"ok": True, "admin": "/admin"})
