import sqlite3
from typing import Optional
from fastapi import FastAPI, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="Devices Management API")

# السماح بالاتصال من لوحة التحكم على GitHub Pages ومن التطبيق
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_PATH = "devices.db"

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                deviceId TEXT UNIQUE NOT NULL,
                serialNumber TEXT DEFAULT '-',
                is_default INTEGER DEFAULT 0,
                is_active INTEGER DEFAULT 1
            )
        """)
        conn.commit()

init_db()

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

class DeviceRegister(BaseModel):
    name: str
    deviceId: str
    serialNumber: Optional[str] = "-"

class DeviceAction(BaseModel):
    id: int
    name: Optional[str] = None

@app.get("/")
def health_check():
    return {"is_success": True, "message": "Render API is running"}

# 1. جلب قائمة الأجهزة
@app.get("/api/v1/account/devices")
def list_devices():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM devices ORDER BY is_default DESC, id ASC").fetchall()
        data = [
            {
                "id": r["id"],
                "name": r["name"],
                "deviceId": r["deviceId"],
                "serialNumber": r["serialNumber"],
                "is_default": bool(r["is_default"]),
                "is_active": bool(r["is_active"]),
            }
            for r in rows
        ]
    return {"is_success": True, "message": "تم جلب قائمة الأجهزة", "data": data}

# 2. تسجيل أو تحديث جهاز قادم من تطبيق Flutter
@app.post("/api/v1/account/devices")
def register_device(item: DeviceRegister, authorization: Optional[str] = Header(None)):
    with get_db() as conn:
        existing = conn.execute("SELECT * FROM devices WHERE deviceId = ?", (item.deviceId,)).fetchone()
        if existing:
            conn.execute(
                "UPDATE devices SET name = ?, serialNumber = ? WHERE deviceId = ?",
                (item.name, item.serialNumber or "-", item.deviceId),
            )
            conn.commit()
            return {"is_success": True, "message": "تم تحديث بيانات الجهاز", "data": {"id": existing["id"]}}

        count = conn.execute("SELECT COUNT(*) as c FROM devices").fetchone()["c"]
        is_def = 1 if count == 0 else 0
        cur = conn.execute(
            "INSERT INTO devices (name, deviceId, serialNumber, is_default, is_active) VALUES (?, ?, ?, ?, 1)",
            (item.name, item.deviceId, item.serialNumber or "-", is_def),
        )
        conn.commit()
        return {"is_success": True, "message": "تم تسجيل الجهاز بنجاح", "data": {"id": cur.lastrowid}}

# 3. تغيير اسم الجهاز
@app.post("/api/v1/account/device/rename")
def rename_device(body: DeviceAction):
    with get_db() as conn:
        conn.execute("UPDATE devices SET name = ? WHERE id = ?", (body.name, body.id))
        conn.commit()
    return {"is_success": True, "message": "تم تعديل اسم الجهاز"}

# 4. تفعيل الجهاز
@app.post("/api/v1/account/device/activate")
def activate_device(body: DeviceAction):
    with get_db() as conn:
        conn.execute("UPDATE devices SET is_active = 1 WHERE id = ?", (body.id,))
        conn.commit()
    return {"is_success": True, "message": "تم تفعيل الجهاز"}

# 5. إيقاف الجهاز
@app.post("/api/v1/account/device/deactivate")
def deactivate_device(body: DeviceAction):
    with get_db() as conn:
        conn.execute("UPDATE devices SET is_active = 0 WHERE id = ?", (body.id,))
        conn.commit()
    return {"is_success": True, "message": "تم إيقاف الجهاز"}

# 6. حذف الجهاز
@app.post("/api/v1/account/device/delete")
def delete_device(body: DeviceAction):
    with get_db() as conn:
        conn.execute("DELETE FROM devices WHERE id = ?", (body.id,))
        conn.commit()
    return {"is_success": True, "message": "تم حذف الجهاز"}

# 7. تعيين الجهاز الافتراضي
@app.post("/api/v1/account/devices/default/request")
def set_default_device(body: DeviceAction):
    with get_db() as conn:
        conn.execute("UPDATE devices SET is_default = 0")
        conn.execute("UPDATE devices SET is_default = 1 WHERE id = ?", (body.id,))
        conn.commit()
    return {"is_success": True, "message": "تم تعيين الجهاز كافتراضي"}
