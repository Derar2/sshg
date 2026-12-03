import base64
import json
import os
from pathlib import Path
from typing import Optional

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

DEFAULT_SETTINGS = {
    "lat": 15.4542,
    "lng": 45.3253,
    "location_name": "الموقع المعتمد",
}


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
    CONFIG_FILE.write_text(
        json.dumps(clean, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return clean


CURRENT_SETTINGS = load_settings()


class LocationSettingsUpdate(BaseModel):
    lat: float
    lng: float
    location_name: str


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


def encrypt_remit_data(payload: dict, financial_number: str) -> str:
    """
    يولّد سلسلة Base64 تحتوي على:
    iv (16 bytes) + ciphertext (AES-256-CTR / AESMode.sic مع PKCS7)
    """
    key_str = build_encryption_key(financial_number)
    key_bytes = key_str.encode("utf-8")[:32]
    iv = os.urandom(16)

    raw_json = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    padder = padding.PKCS7(128).padder()
    padded_bytes = padder.update(raw_json) + padder.finalize()

    cipher = Cipher(algorithms.AES(key_bytes), modes.CTR(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_bytes) + encryptor.finalize()

    return base64.b64encode(iv + ciphertext).decode("utf-8")


@app.get("/")
def health_check():
    return {
        "status": "ok",
        "service": "check_remit_location1",
        "admin_url": "/admin",
    }


@app.get("/api/settings")
def get_settings_api():
    return CURRENT_SETTINGS


@app.post("/api/settings")
def update_settings_api(payload: LocationSettingsUpdate):
    global CURRENT_SETTINGS
    CURRENT_SETTINGS = save_settings(payload.model_dump())
    return {"status": "saved", "settings": CURRENT_SETTINGS}


@app.get("/admin", response_class=HTMLResponse)
def admin_panel():
    html = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>لوحة تحكم الموقع والإحداثيات</title>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body {
      margin: 0;
      min-height: 100vh;
      background: #0f172a;
      color: #e2e8f0;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .card {
      width: 100%;
      max-width: 460px;
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 16px;
      padding: 24px;
      box-shadow: 0 20px 40px rgba(0,0,0,0.35);
    }
    h1 { margin: 0 0 6px; font-size: 20px; color: #f8fafc; }
    p.sub { margin: 0 0 20px; font-size: 13px; color: #94a3b8; }
    .field { margin-bottom: 16px; }
    label { display: block; margin-bottom: 6px; font-size: 14px; color: #cbd5e1; }
    input {
      width: 100%;
      padding: 11px 13px;
      border-radius: 10px;
      border: 1px solid #475569;
      background: #0f172a;
      color: #f8fafc;
      font-size: 15px;
      outline: none;
    }
    input:focus { border-color: #38bdf8; }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    button {
      width: 100%;
      padding: 12px;
      border: none;
      border-radius: 10px;
      background: #0284c7;
      color: #fff;
      font-size: 15px;
      font-weight: 600;
      cursor: pointer;
    }
    button:hover { background: #0369a1; }
    .msg {
      margin-top: 14px;
      padding: 10px 12px;
      border-radius: 10px;
      font-size: 13px;
      display: none;
    }
    .msg.ok { display: block; background: #064e3b; color: #a7f3d0; border: 1px solid #10b981; }
    .msg.err { display: block; background: #450a0a; color: #fecaca; border: 1px solid #ef4444; }
  </style>
</head>
<body>
  <div class="card">
    <h1>لوحة تحكم الموقع</h1>
    <p class="sub">تعديل الإحداثيات واسم الموقع المعتمد لخدمة التحقق</p>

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

  <script>
    const form = document.getElementById("settingsForm");
    const statusBox = document.getElementById("statusBox");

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

    loadCurrent();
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

    print("FINANCIAL_NUMBER:", repr(financial_number))
    print("USING LOCATION:", location_name, lat, lng)
    return JSONResponse(content=response_payload)import base64
import json
import os
from typing import Optional

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="Remit Location Verification API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class RemitLocationRequest(BaseModel):
    financial_number: str
    lat: Optional[float] = 15.4542
    lng: Optional[float] = 45.3253
    location_name: Optional[str] = "الموقع المعتمد"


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


def encrypt_remit_data(payload: dict, financial_number: str) -> str:
    """
    يولّد سلسلة Base64 تحتوي على:
    iv (16 bytes) + ciphertext (AES-256-CTR / AESMode.sic مع PKCS7)
    """
    key_str = build_encryption_key(financial_number)
    key_bytes = key_str.encode("utf-8")[:32]
    iv = os.urandom(16)

    raw_json = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    padder = padding.PKCS7(128).padder()
    padded_bytes = padder.update(raw_json) + padder.finalize()

    cipher = Cipher(algorithms.AES(key_bytes), modes.CTR(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_bytes) + encryptor.finalize()

    return base64.b64encode(iv + ciphertext).decode("utf-8")


@app.get("/")
def health_check():
    return {"status": "ok", "service": "check_remit_location1"}


@app.api_route("/api/check_remit_location1", methods=["GET", "POST"])
async def check_remit_location(request: Request):
    raw_body = await request.body()
    print("=== INCOMING REQUEST ===")
    print("METHOD:", request.method)
    print("HEADERS:", dict(request.headers))
    print("QUERY PARAMS:", dict(request.query_params))
    print("RAW BODY:", raw_body.decode("utf-8", errors="replace"))

    financial_number = ""
    lat = 15.4542
    lng = 45.3253
    location_name = "الموقع المعتمد"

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

    print("FINANCIAL_NUMBER:", repr(financial_number))
    print("RESPONSE KEYS:", list(response_payload.keys()))
    return response_payloadimport base64
import json
import os
from typing import Optional

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="Remit Location Verification API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class RemitLocationRequest(BaseModel):
    financial_number: str
    lat: Optional[float] = 15.4542
    lng: Optional[float] = 45.3253
    location_name: Optional[str] = "الموقع المعتمد"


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


def encrypt_remit_data(payload: dict, financial_number: str) -> str:
    """
    يولّد سلسلة Base64 تحتوي على:
    iv (16 bytes) + ciphertext (AES-256-CTR / AESMode.sic مع PKCS7)
    """
    key_str = build_encryption_key(financial_number)
    key_bytes = key_str.encode("utf-8")[:32]
    iv = os.urandom(16)

    raw_json = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    padder = padding.PKCS7(128).padder()
    padded_bytes = padder.update(raw_json) + padder.finalize()

    cipher = Cipher(algorithms.AES(key_bytes), modes.CTR(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_bytes) + encryptor.finalize()

    return base64.b64encode(iv + ciphertext).decode("utf-8")


@app.get("/")
def health_check():
    return {"status": "ok", "service": "check_remit_location1"}


@app.api_route("/api/check_remit_location1", methods=["GET", "POST"])
async def check_remit_location(request: Request):
    raw_body = await request.body()
    print("=== INCOMING REQUEST ===")
    print("METHOD:", request.method)
    print("HEADERS:", dict(request.headers))
    print("QUERY PARAMS:", dict(request.query_params))
    print("RAW BODY:", raw_body.decode("utf-8", errors="replace"))

    financial_number = ""
    lat = 15.4542
    lng = 45.3253
    location_name = "الموقع المعتمد"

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

    print("FINANCIAL_NUMBER:", repr(financial_number))
    print("RESPONSE KEYS:", list(response_payload.keys()))
    return response_payload
