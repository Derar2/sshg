import base64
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
    يطابق منطق ApiService::_buildEncryptionKey:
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
    بحيث يقرأ التطبيق أول 16 بايت كـ IV ويفك الباقي إلى JSON يحتوي على lat و lng.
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
    financial_number = ""
    lat = 15.4542
    lng = 45.3253
    location_name = "الموقع المعتمد"

    if request.method == "POST":
        try:
            body = await request.json()
            if isinstance(body, dict):
                financial_number = str(body.get("financial_number") or "")
                if body.get("lat") is not None:
                    lat = float(body["lat"])
                if body.get("lng") is not None:
                    lng = float(body["lng"])
                if body.get("location_name"):
                    location_name = str(body["location_name"])
        except Exception:
            pass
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

    return {
        "success": True,
        "location_name": location_name,
        "data": encrypted_data,
        "message": "تم التحقق من الرقم المالي بنجاح",
    }
