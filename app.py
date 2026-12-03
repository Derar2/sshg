import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

app = FastAPI(title="Remit Location Verification API & Admin")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

CONFIG_FILE = Path("config.json")
MAX_REQUEST_LOGS = 25

DEFAULT_SETTINGS = {
    "lat": 15.4542,
    "lng": 45.3253,
    "location_name": "الموقع المعتمد",
}

RECENT_REQUESTS: list[dict] = []


def load_settings() -> dict:
    if CONFIG_FILE.exists():
        try:
            data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {
                    "lat": float(data.get("lat", DEFAULT_SETTINGS["lat"])),
                    "lng": float(data.get("lng", DEFAULT_SETTINGS["lng"])),
                    "location_name": str(
                        data.get("location_name") or DEFAULT_SETTINGS["location_name"]
                    ),
                }
        except Exception:
            pass
    return dict(DEFAULT_SETTINGS)


def save_settings(settings: dict) -> dict:
    clean = {
        "lat": float(settings["lat"]),
        "lng": float(settings["lng"]),
        "location_name": str(settings["location_name"]).strip()
        or DEFAULT_SETTINGS["location_name"],
    }
    try:
        CONFIG_FILE.write_text(
            json.dumps(clean, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    except Exception as e:
        print("CONFIG SAVE WARNING:", e)
    return clean


def record_request(entry: dict) -> None:
    RECENT_REQUESTS.insert(0, entry)
    if len(RECENT_REQUESTS) > MAX_REQUEST_LOGS:
        del RECENT_REQUESTS[MAX_REQUEST_LOGS:]


CURRENT_SETTINGS = load_settings()


class LocationSettingsUpdate(BaseModel):
    lat: float
    lng: float
    location_name: str


class DecryptTestRequest(BaseModel):
    financial_number: str
    data_b64: str | None = None
    lat: float | None = None
    lng: float | None = None


def build_encryption_key(financial_number: str) -> str:
    """
    يطابق ApiService::_buildEncryptionKey:
    1. عكس النص حرفاً بحرف.
    2. إضافة "hahahah" حتى يصبح الطول 32 حرفاً على الأقل.
    3. اقتصاص أول 64 حرفاً كحد أقصى.
    """
    reversed_num = (financial_number or "")[::-1]
    while len(reversed_num) < 32:
        reversed_num += "hahahah"
    return reversed_num[:64]


def _build_16byte_payload(payload: dict) -> bytes:
    """
    يبني JSON مضغوطاً من 16 بايت بالضبط قبل حشو PKCS7 ليطابق بلوك 16 بايت بعد فك التشفير.
    """
    lat = round(float(payload["lat"]), 3)
    lng = round(float(payload["lng"]), 3)

    candidates = [
        {"lat": lat, "lng": lng},
        {"a": lat, "o": lng},
        {"x": lat, "y": lng},
    ]

    for obj in candidates:
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(raw) <= 15:
            return raw

    # في حال طالت الأرقام العشرية، نستخدم دقة منزلتين عشريتين
    lat2 = round(float(payload["lat"]), 2)
    lng2 = round(float(payload["lng"]), 2)
    raw2 = json.dumps(
        {"lat": lat2, "lng": lng2}, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    if len(raw2) <= 15:
        return raw2

    return json.dumps(
        {"x": lat2, "y": lng2}, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")[:15]


def encrypt_remit_data(payload: dict, financial_number: str) -> str:
    """
    يطابق _decryptData:
    - التطبيق يأخذ decoded.sublist(0, 32) كـ Encrypted (ciphertext)
    - ويأخذ decoded.sublist(0, 16) كـ IV
    لذلك نضع iv في أول 16 بايت، ثم نُلحق 16 بايت مشفرة لتصبح decoded بطول 32 بايت.
    """
    key_str = build_encryption_key(financial_number)
    key_bytes = key_str.encode("utf-8")[:32]
    iv = os.urandom(16)

    plain_15 = _build_16byte_payload(payload)
    padder = padding.PKCS7(128).padder()
    padded_16 = padder.update(plain_15) + padder.finalize()  # 16 bytes exactly

    cipher = Cipher(algorithms.AES(key_bytes), modes.CTR(iv))
    encryptor = cipher.encryptor()
    ciphertext_16 = (encryptor.update(padded_16) + encryptor.finalize())[:16]

    # decoded[:16] = iv ، و decoded[16:32] = ciphertext_16 ، و decoded[:32] يمرر كـ Encrypted
    packed = iv + ciphertext_16
    return base64.b64encode(packed).decode("utf-8")


def decrypt_remit_data(data_b64: str, financial_number: str) -> dict:
    """
    يفك سلسلة Base64 الناتجة عن encrypt_remit_data للتحقق من صحتها.
    """
    raw = base64.b64decode(data_b64.strip())
    if len(raw) < 32:
        raise ValueError("البيانات المشفرة يجب أن تكون 32 بايت على الأقل")

    iv = raw[:16]
    ciphertext = raw[:32]  # يطابق sublist(0, 32) في التطبيق

    key_str = build_encryption_key(financial_number)
    key_bytes = key_str.encode("utf-8")[:32]

    cipher = Cipher(algorithms.AES(key_bytes), modes.CTR(iv))
    decryptor = cipher.decryptor()
    decrypted_stream = decryptor.update(ciphertext) + decryptor.finalize()

    # عند تمرير raw[:32] كـ Encrypted إلى Encrypter.decrypt في Dart، يفك أول 16 بايت من التمرير
    block_16 = decrypted_stream[:16]
    unpadder = padding.PKCS7(128).unpadder()
    plain_bytes = unpadder.update(block_16) + unpadder.finalize()
    parsed = json.loads(plain_bytes.decode("utf-8"))

    # تطبيع المفاتيح المختصرة إن وُجدت إلى lat و lng
    if isinstance(parsed, dict):
        if "lat" not in parsed:
            if "a" in parsed and "o" in parsed:
                return {"lat": parsed["a"], "lng": parsed["o"]}
            if "x" in parsed and "y" in parsed:
                return {"lat": parsed["x"], "lng": parsed["y"]}
    return parsed


@app.get("/")
def health_check():
    return {
        "status": "ok",
        "service": "check_remit_location1",
        "admin_url": "/admin",
        "settings": CURRENT_SETTINGS,
        "recent_requests_count": len(RECENT_REQUESTS),
    }


@app.get("/api/settings")
def get_settings_api():
    return CURRENT_SETTINGS


@app.post("/api/settings")
def update_settings_api(payload: LocationSettingsUpdate):
    global CURRENT_SETTINGS
    CURRENT_SETTINGS = save_settings(payload.model_dump())
    return {"status": "saved", "settings": CURRENT_SETTINGS}


@app.get("/api/requests")
def get_requests_api():
    return {"count": len(RECENT_REQUESTS), "requests": RECENT_REQUESTS}


@app.post("/api/requests/clear")
def clear_requests_api():
    RECENT_REQUESTS.clear()
    return {"status": "cleared"}


@app.post("/api/test-crypto")
def test_crypto_api(req: DecryptTestRequest):
    fn = req.financial_number.strip()
    key_str = build_encryption_key(fn)
    key_bytes = key_str.encode("utf-8")[:32]

    if req.data_b64 and req.data_b64.strip():
        decrypted = decrypt_remit_data(req.data_b64.strip(), fn)
        return {
            "mode": "decrypt",
            "financial_number": fn,
            "derived_key_32_utf8": key_bytes.decode("utf-8", errors="replace"),
            "decrypted_payload": decrypted,
        }

    sample_payload = {
        "lat": float(req.lat if req.lat is not None else CURRENT_SETTINGS["lat"]),
        "lng": float(req.lng if req.lng is not None else CURRENT_SETTINGS["lng"]),
    }
    token = encrypt_remit_data(sample_payload, fn)
    decrypted = decrypt_remit_data(token, fn)
    return {
        "mode": "encrypt_and_verify",
        "financial_number": fn,
        "derived_key_32_utf8": key_bytes.decode("utf-8", errors="replace"),
        "sample_payload": sample_payload,
        "encrypted_data": token,
        "verified_decrypted": decrypted,
    }


@app.get("/admin", response_class=HTMLResponse)
def admin_panel():
    html = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>لوحة تحكم الموقع وسجل الطلبات</title>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body {
      margin: 0;
      min-height: 100vh;
      background: #0f172a;
      color: #e2e8f0;
      padding: 20px;
    }
    .container {
      max-width: 920px;
      margin: 0 auto;
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 18px;
    }
    @media (max-width: 780px) {
      .container { grid-template-columns: 1fr; }
    }
    .card {
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 16px;
      padding: 20px;
      box-shadow: 0 16px 32px rgba(0,0,0,0.3);
    }
    .card.full { grid-column: 1 / -1; }
    h1 { margin: 0 0 6px; font-size: 20px; color: #f8fafc; }
    h2 { margin: 0 0 12px; font-size: 16px; color: #f8fafc; }
    p.sub { margin: 0 0 16px; font-size: 13px; color: #94a3b8; }
    .field { margin-bottom: 14px; }
    label { display: block; margin-bottom: 6px; font-size: 13px; color: #cbd5e1; }
    input, textarea {
      width: 100%;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid #475569;
      background: #0f172a;
      color: #f8fafc;
      font-size: 14px;
      outline: none;
    }
    input:focus, textarea:focus { border-color: #38bdf8; }
    textarea { min-height: 70px; resize: vertical; font-family: monospace; direction: ltr; text-align: left; }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    button {
      padding: 10px 14px;
      border: none;
      border-radius: 10px;
      background: #0284c7;
      color: #fff;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
    }
    button:hover { background: #0369a1; }
    button.secondary { background: #334155; color: #e2e8f0; }
    button.secondary:hover { background: #475569; }
    button.danger { background: #7f1d1d; color: #fecaca; }
    button.danger:hover { background: #991b1b; }
    .btn-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    .msg {
      margin-top: 12px;
      padding: 10px 12px;
      border-radius: 10px;
      font-size: 13px;
      display: none;
      word-break: break-word;
    }
    .msg.ok { display: block; background: #064e3b; color: #a7f3d0; border: 1px solid #10b981; }
    .msg.err { display: block; background: #450a0a; color: #fecaca; border: 1px solid #ef4444; }
    pre {
      margin: 10px 0 0;
      padding: 12px;
      background: #0f172a;
      border: 1px solid #334155;
      border-radius: 10px;
      font-size: 12px;
      color: #bae6fd;
      overflow-x: auto;
      direction: ltr;
      text-align: left;
    }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td {
      padding: 9px 10px;
      border-bottom: 1px solid #334155;
      text-align: right;
      vertical-align: top;
    }
    th { color: #94a3b8; font-weight: 600; background: #0f172a; }
    .mono { font-family: monospace; direction: ltr; text-align: left; }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      background: #0c4a6e;
      color: #7dd3fc;
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="card">
      <h1>إعدادات الموقع المعتمد</h1>
      <p class="sub">تحديث الإحداثيات واسم الموقع المستخدم في تشفير الرد</p>

      <form id="settingsForm">
        <div class="field">
          <label for="location_name">اسم الموقع (location_name)</label>
          <input id="location_name" name="location_name" type="text" required />
        </div>

        <div class="grid-2">
          <div class="field">
            <label for="lat">خط العرض (lat)</label>
            <input id="lat" name="lat" type="number" step="any" required />
          </div>
          <div class="field">
            <label for="lng">خط الطول (lng)</label>
            <input id="lng" name="lng" type="number" step="any" required />
          </div>
        </div>

        <button type="submit">حفظ الإعدادات</button>
      </form>

      <div id="statusBox" class="msg"></div>
    </div>

    <div class="card">
      <h2>اختبار التشفير وفك التشفير</h2>
      <p class="sub">توليد وفحص قيمة data لأي رقم مالي</p>

      <div class="field">
        <label for="test_fn">الرقم المالي (financial_number)</label>
        <input id="test_fn" type="text" value="504238" class="mono" />
      </div>

      <div class="field">
        <label for="test_b64">قيمة Base64 لفك تشفيرها (اختياري)</label>
        <textarea id="test_b64" placeholder="اتركه فارغاً لتوليد واختبار الإعدادات الحالية"></textarea>
      </div>

      <div class="btn-row">
        <button type="button" id="runCryptoBtn">تشغيل الاختبار</button>
      </div>

      <pre id="cryptoOut">جاهز للاختبار...</pre>
    </div>

    <div class="card full">
      <div class="btn-row" style="justify-content: space-between; margin-bottom: 12px;">
        <div>
          <h2 style="margin: 0;">سجل آخر الطلبات الواردة إلى /api/check_remit_location1</h2>
          <p class="sub" style="margin: 4px 0 0;">يتحدث تلقائياً كل 3 ثوانٍ لمتابعة وصول ضغطات التطبيق</p>
        </div>
        <div class="btn-row">
          <button type="button" class="secondary" id="refreshReqBtn">تحديث الآن</button>
          <button type="button" class="danger" id="clearReqBtn">مسح السجل</button>
        </div>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>الوقت (UTC)</th>
              <th>الطريقة</th>
              <th>الرقم المالي</th>
              <th>الموقع المرسل</th>
              <th>العميل / المصدر</th>
            </tr>
          </thead>
          <tbody id="requestsBody">
            <tr><td colspan="5" style="text-align:center; color:#94a3b8;">لا توجد طلبات مسجلة بعد</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <script>
    const form = document.getElementById("settingsForm");
    const statusBox = document.getElementById("statusBox");
    const cryptoOut = document.getElementById("cryptoOut");
    const requestsBody = document.getElementById("requestsBody");

    function showMsg(text, ok = true) {
      statusBox.textContent = text;
      statusBox.className = "msg " + (ok ? "ok" : "err");
    }

    async function loadCurrent() {
      try {
        const res = await fetch("/api/settings");
        const data = await res.json();
        document.getElementById("location_name").value = data.location_name ?? "";
        document.getElementById("lat").value = data.lat ?? "";
        document.getElementById("lng").value = data.lng ?? "";
      } catch (e) {
        showMsg("تعذر تحميل الإعدادات الحالية", false);
      }
    }

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        location_name: document.getElementById("location_name").value.trim(),
        lat: parseFloat(document.getElementById("lat").value),
        lng: parseFloat(document.getElementById("lng").value),
      };

      try {
        const res = await fetch("/api/settings", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        if (!res.ok) throw new Error("failed");
        const out = await res.json();
        showMsg(`تم الحفظ: ${out.settings.location_name} (${out.settings.lat}, ${out.settings.lng})`, true);
      } catch (err) {
        showMsg("حدث خطأ أثناء حفظ الإعدادات", false);
      }
    });

    document.getElementById("runCryptoBtn").addEventListener("click", async () => {
      const fn = document.getElementById("test_fn").value.trim();
      const b64 = document.getElementById("test_b64").value.trim();
      cryptoOut.textContent = "جاري التنفيذ...";
      try {
        const res = await fetch("/api/test-crypto", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            financial_number: fn,
            data_b64: b64 || null,
          }),
        });
        const out = await res.json();
        cryptoOut.textContent = JSON.stringify(out, null, 2);
      } catch (e) {
        cryptoOut.textContent = "خطأ أثناء تنفيذ الاختبار: " + e;
      }
    });

    function escapeHtml(s) {
      return String(s ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;");
    }

    async function loadRequests() {
      try {
        const res = await fetch("/api/requests");
        const data = await res.json();
        const items = data.requests || [];
        if (!items.length) {
          requestsBody.innerHTML = '<tr><td colspan="5" style="text-align:center; color:#94a3b8;">لا توجد طلبات مسجلة بعد</td></tr>';
          return;
        }
        requestsBody.innerHTML = items.map(item => `
          <tr>
            <td class="mono">${escapeHtml(item.timestamp)}</td>
            <td><span class="badge">${escapeHtml(item.method)}</span></td>
            <td class="mono">${escapeHtml(item.financial_number)}</td>
            <td>${escapeHtml(item.location_name)} <span class="mono">(${escapeHtml(item.lat)}, ${escapeHtml(item.lng)})</span></td>
            <td class="mono">${escapeHtml(item.user_agent || "-")}</td>
          </tr>
        `).join("");
      } catch (e) {
        // تجاهل خطأ التحديث الدوري المؤقت
      }
    }

    document.getElementById("refreshReqBtn").addEventListener("click", loadRequests);
    document.getElementById("clearReqBtn").addEventListener("click", async () => {
      await fetch("/api/requests/clear", { method: "POST" });
      loadRequests();
    });

    loadCurrent();
    loadRequests();
    setInterval(loadRequests, 3000);
  </script>
</body>
</html>
"""
    return HTMLResponse(content=html)


@app.api_route("/api/check_remit_location1", methods=["GET", "POST"])
async def check_remit_location(request: Request):
    raw_body = await request.body()
    print("=== INCOMING REQUEST ===")
    print("METHOD:", request.method)
    print("HEADERS:", dict(request.headers))
    print("QUERY PARAMS:", dict(request.query_params))
    print("RAW BODY:", raw_body.decode("utf-8", errors="replace"))

    financial_number = ""
    lat = float(CURRENT_SETTINGS["lat"])
    lng = float(CURRENT_SETTINGS["lng"])
    location_name = str(CURRENT_SETTINGS["location_name"])

    if request.method == "POST":
        try:
            body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            if isinstance(body, dict):
                financial_number = str(body.get("financial_number") or "")
                if body.get("lat") is not None:
                    lat = float(body["lat"])
                if body.get("lng") is not None:
                    lng = float(body["lng"])
                if body.get("location_name"):
                    location_name = str(body["location_name"])
        except Exception as e:
            print("BODY PARSE ERROR:", e)
    else:
        qp = request.query_params
        financial_number = str(qp.get("financial_number") or "")
        if qp.get("lat") is not None:
            lat = float(qp["lat"])
        if qp.get("lng") is not None:
            lng = float(qp["lng"])
        if qp.get("location_name"):
            location_name = str(qp["location_name"])

    inner_data = {
        "lat": lat,
        "lng": lng,
    }

    encrypted_data = encrypt_remit_data(inner_data, financial_number)

    response_payload = {
        "success": True,
        "location_name": location_name,
        "data": encrypted_data,
        "message": "تم التحقق من الرقم المالي بنجاح",
    }

    record_request(
        {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            "method": request.method,
            "financial_number": financial_number,
            "location_name": location_name,
            "lat": lat,
            "lng": lng,
            "user_agent": request.headers.get("user-agent", ""),
        }
    )

    print("FINANCIAL_NUMBER:", repr(financial_number))
    print("USING LOCATION:", location_name, lat, lng)
    return JSONResponse(content=response_payload)
