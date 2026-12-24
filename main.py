import os
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    create_engine,
    func,
)
from sqlalchemy.orm import Session, declarative_base, relationship, sessionmaker

# ==========================================
# 1. إعداد قاعدة البيانات
# ==========================================
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./devices_auth.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# ضبط إرجاع debug_otp عبر متغير بيئة (اجعله "0" عند النشر الفعلي)
DEBUG_OTP = os.getenv("DEBUG_OTP", "1") == "1"


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ==========================================
# 2. جداول قاعدة البيانات
# ==========================================
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    phone = Column(String(25), unique=True, index=True, nullable=False)
    password_hash = Column(String(256), nullable=False)
    otp_code = Column(String(10), nullable=True)
    otp_expires_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow)

    devices = relationship("UserDevice", back_populates="user", cascade="all, delete-orphan")


class UserDevice(Base):
    __tablename__ = "user_devices"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    device_uuid = Column(String(128), index=True, nullable=False)
    device_token_hash = Column(String(128), nullable=False)
    device_name = Column(String(100), default="Unknown Device")
    device_brand = Column(String(64), nullable=True)
    device_os = Column(String(64), nullable=True)
    is_physical = Column(Boolean, default=True)
    is_active = Column(Boolean, default=False)
    is_default = Column(Boolean, default=False)
    last_login = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow)

    user = relationship("User", back_populates="devices")

    __table_args__ = (
        UniqueConstraint("user_id", "device_uuid", name="uq_user_device_uuid"),
    )


Base.metadata.create_all(bind=engine)


# ==========================================
# 3. تهيئة تطبيق FastAPI
# ==========================================
app = FastAPI(
    title="Shilling Device Control & Auth API",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return f"pbkdf2${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, salt, hex_dk = stored_hash.split("$", 2)
        if algo != "pbkdf2":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
        return secrets.compare_digest(dk.hex(), hex_dk)
    except ValueError:
        return False


def generate_otp() -> str:
    return f"{secrets.randbelow(900000) + 100000}"


# ==========================================
# 4. نماذج الطلبات (Schemas)
# ==========================================
class RegisterRequest(BaseModel):
    phone: str = Field(..., min_length=6, max_length=25)
    password: str = Field(..., min_length=6)
    device_name: str = "Unknown Device"


class LoginRequest(BaseModel):
    phone: str
    password: str
    device_name: str = "Unknown Device"


class OtpVerifyRequest(BaseModel):
    phone: str
    otp_code: str


class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str = Field(..., min_length=6)


class RenameDeviceRequest(BaseModel):
    device_id: int
    device_name: str = Field(..., min_length=1, max_length=100)


class DefaultDeviceRequest(BaseModel):
    target_device_id: int


# ==========================================
# 5. طبقة التحقق من الجهاز
# ==========================================
def get_verified_device(
    x_device_uuid: str = Header(..., alias="x-device-uuid"),
    x_device_token: str = Header(..., alias="x-device-token"),
    db: Session = Depends(get_db),
) -> UserDevice:
    token_hashed = hash_token(x_device_token)
    device = (
        db.query(UserDevice)
        .filter(
            UserDevice.device_uuid == x_device_uuid,
            UserDevice.device_token_hash == token_hashed,
            UserDevice.is_active.is_(True),
        )
        .first()
    )
    if not device:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unverified or inactive device. Please verify via OTP.",
        )
    return device


# ==========================================
# 6. لوحة التحكم HTML (/dashboard)
# ==========================================
DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Shilling Device Control — إدارة الأجهزة</title>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, 'Segoe UI', Tahoma, sans-serif; }
    body { margin: 0; background-color: #F3F4F6; color: #1F2937; }
    .topbar {
      background-color: #E5E7EB; padding: 14px 20px;
      display: flex; align-items: center; justify-content: space-between;
      position: sticky; top: 0; z-index: 10; border-bottom: 1px solid #D1D5DB;
    }
    .topbar h1 { margin: 0; font-size: 18px; font-weight: 700; color: #374151; }
    .container { max-width: 680px; margin: 18px auto; padding: 0 14px 40px; }
    .auth-card {
      background: #FFFFFF; border-radius: 16px; padding: 18px;
      margin-bottom: 14px; box-shadow: 0 3px 8px rgba(0,0,0,0.06);
    }
    .auth-card h3 { margin: 0 0 12px 0; font-size: 15px; color: #374151; }
    input {
      width: 100%; padding: 10px 12px; border: 1px solid #D1D5DB;
      border-radius: 10px; margin-bottom: 10px; font-size: 14px; background: #F9FAFB;
    }
    .btn {
      border: none; border-radius: 8px; padding: 9px 14px;
      font-size: 13px; font-weight: 700; cursor: pointer;
    }
    .btn-teal { background: #00897B; color: #FFFFFF; }
    .btn-gray { background: #6B7280; color: #FFFFFF; }
    .btn-light { background: #E5E7EB; color: #374151; }
    .stats {
      display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 14px;
    }
    .stat-card {
      background: #FFFFFF; border-radius: 14px; padding: 12px;
      text-align: center; box-shadow: 0 2px 6px rgba(0,0,0,0.05);
    }
    .stat-label { font-size: 12px; color: #6B7280; }
    .stat-num { font-size: 22px; font-weight: 800; color: #00897B; margin-top: 4px; }
    .toolbar { display: flex; gap: 8px; margin-bottom: 14px; }
    .toolbar input { margin-bottom: 0; }
    .device-card {
      background-color: #FFFFFF; border-radius: 16px; padding: 14px 16px;
      margin-bottom: 12px; box-shadow: 0 3px 8px rgba(0,0,0,0.06);
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
    }
    .device-right { display: flex; align-items: center; gap: 12px; min-width: 0; flex: 1; }
    .phone-circle {
      width: 44px; height: 44px; min-width: 44px; border-radius: 50%;
      background-color: #00897B; display: flex; align-items: center;
      justify-content: center; color: #FFFFFF;
    }
    .device-info { min-width: 0; flex: 1; }
    .device-name { font-size: 15px; font-weight: 700; color: #1F2937; margin-bottom: 2px; }
    .device-meta { font-size: 11px; color: #9CA3AF; margin-bottom: 3px; }
    .device-uuid {
      font-size: 11.5px; font-family: monospace; color: #6B7280;
      direction: ltr; text-align: right; word-break: break-all; cursor: pointer;
    }
    .device-uuid:hover { color: #00897B; text-decoration: underline; }
    .badge-main {
      background-color: #8BC34A; color: #FFFFFF; font-size: 12px;
      font-weight: 700; padding: 6px 12px; border-radius: 6px; white-space: nowrap;
    }
    .device-controls { display: flex; align-items: center; gap: 8px; }
    .btn-status {
      color: #FFFFFF; border: none; border-radius: 6px; padding: 5px 11px;
      font-size: 12px; font-weight: 700; cursor: pointer; white-space: nowrap;
    }
    .status-disable { background-color: #6B7280; }
    .status-enable { background-color: #00897B; }
    .icon-btn {
      background: none; border: none; padding: 4px; cursor: pointer;
      color: #6B7280; display: flex; align-items: center; justify-content: center;
    }
    .icon-btn:hover { color: #1F2937; }
    .alert {
      background: #FEF3C7; color: #92400E; padding: 10px 14px;
      border-radius: 10px; font-size: 13px; margin-bottom: 14px; display: none; text-align: center;
    }
    .hidden { display: none !important; }
  </style>
</head>
<body>
  <div class="topbar">
    <button class="icon-btn" onclick="loadDevices()" title="تحديث">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
        <path d="M23 4v6h-6M1 20v-6h6"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>
      </svg>
    </button>
    <h1>إدارة الأجهزة</h1>
    <button id="logoutBtn" class="btn btn-light hidden" onclick="logout()">خروج</button>
  </div>

  <div class="container">
    <div id="alertBox" class="alert"></div>

    <div id="authSection">
      <div class="auth-card">
        <h3>تسجيل الدخول أو إنشاء حساب</h3>
        <input type="text" id="phoneInput" placeholder="رقم الهاتف (مثال: 770000000)" />
        <input type="password" id="passInput" placeholder="كلمة المرور" />
        <input type="text" id="devNameInput" value="Xiaomi" placeholder="اسم الجهاز" />
        <div style="display:flex; gap:8px;">
          <button class="btn btn-teal" style="flex:1;" onclick="authAction('login')">دخول</button>
          <button class="btn btn-gray" style="flex:1;" onclick="authAction('registerV2')">حساب جديد</button>
        </div>
      </div>

      <div class="auth-card">
        <h3>تأكيد الجهاز عبر رمز OTP</h3>
        <input type="text" id="otpInput" placeholder="أدخل رمز التحقق (6 أرقام)" />
        <button class="btn btn-teal" style="width:100%;" onclick="verifyOtp()">تفعيل الجهاز وعرض القائمة</button>
      </div>
    </div>

    <div id="dashboardSection" class="hidden">
      <div class="stats">
        <div class="stat-card">
          <div class="stat-label">إجمالي الأجهزة</div>
          <div class="stat-num" id="statTotal">0</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">الأجهزة النشطة</div>
          <div class="stat-num" id="statActive">0</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">المعطلة</div>
          <div class="stat-num" id="statInactive">0</div>
        </div>
      </div>

      <div class="toolbar">
        <input type="text" id="searchInput" placeholder="ابحث باسم الجهاز أو المعرّف..." oninput="loadDevices()" />
        <button class="btn btn-teal" onclick="loadDevices()">بحث</button>
      </div>

      <div id="devicesList"></div>
    </div>
  </div>

<script>
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));

  function getOrCreateUuid() {
    let id = localStorage.getItem('x-device-uuid');
    if (!id) {
      if (window.crypto && typeof crypto.randomUUID === 'function') {
        id = crypto.randomUUID();
      } else {
        id = 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
          const r = Math.random() * 16 | 0;
          return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
        });
      }
      localStorage.setItem('x-device-uuid', id);
    }
    return id;
  }

  const deviceUuid = getOrCreateUuid();

  function showMsg(text) {
    const box = document.getElementById('alertBox');
    box.textContent = text;
    box.style.display = 'block';
    setTimeout(() => { box.style.display = 'none'; }, 4000);
  }

  function copyUuid(uuid) {
    if (navigator.clipboard) {
      navigator.clipboard.writeText(uuid);
    }
    showMsg('تم نسخ المعرّف: ' + uuid);
  }

  function getHeaders() {
    const h = { 'Content-Type': 'application/json', 'x-device-uuid': deviceUuid };
    const token = localStorage.getItem('x-device-token');
    if (token) h['x-device-token'] = token;
    return h;
  }

  async function authAction(endpoint) {
    const phone = document.getElementById('phoneInput').value.trim();
    const password = document.getElementById('passInput').value;
    const device_name = document.getElementById('devNameInput').value.trim() || 'Device';
    if (!phone || !password) return showMsg('أدخل رقم الهاتف وكلمة المرور');
    localStorage.setItem('last-phone', phone);

    const res = await fetch(`/api/v1/auth/${endpoint}`, {
      method: 'POST',
      headers: getHeaders(),
      body: JSON.stringify({ phone, password, device_name })
    });
    const data = await res.json();
    if (!res.ok) return showMsg(data.detail || 'خطأ في البيانات');

    if (data['x-device-token']) localStorage.setItem('x-device-token', data['x-device-token']);
    if (data.status === 'authenticated') {
      loadDevices();
    } else {
      if (data.debug_otp) document.getElementById('otpInput').value = data.debug_otp;
      showMsg('أدخل رمز OTP لتفعيل الجهاز');
    }
  }

  async function verifyOtp() {
    const phone = document.getElementById('phoneInput').value.trim() || localStorage.getItem('last-phone');
    const otp_code = document.getElementById('otpInput').value.trim();
    if (!phone || !otp_code) return showMsg('أدخل رمز التحقق');

    const res = await fetch('/api/v1/auth/verify-by-otp', {
      method: 'POST',
      headers: getHeaders(),
      body: JSON.stringify({ phone, otp_code })
    });
    const data = await res.json();
    if (!res.ok) return showMsg(data.detail || 'رمز غير صحيح');

    localStorage.setItem('x-device-token', data['x-device-token']);
    loadDevices();
  }

  async function loadDevices() {
    const token = localStorage.getItem('x-device-token');
    if (!token) return;

    const q = (document.getElementById('searchInput')?.value || '').trim();
    const url = '/api/v1/account/devices' + (q ? '?q=' + encodeURIComponent(q) : '');
    const res = await fetch(url, { headers: getHeaders() });
    if (!res.ok) return;
    const data = await res.json();

    document.getElementById('authSection').classList.add('hidden');
    document.getElementById('dashboardSection').classList.remove('hidden');
    document.getElementById('logoutBtn').classList.remove('hidden');

    document.getElementById('statTotal').textContent = data.stats.total;
    document.getElementById('statActive').textContent = data.stats.active;
    document.getElementById('statInactive').textContent = data.stats.inactive;

    const list = document.getElementById('devicesList');
    list.innerHTML = '';

    if (!data.devices.length) {
      list.innerHTML = '<div class="auth-card" style="text-align:center;color:#6B7280;">لا توجد أجهزة مطابقة</div>';
      return;
    }

    data.devices.forEach(dev => {
      const card = document.createElement('div');
      card.className = 'device-card';

      const rightControls = dev.is_default
        ? `<span class="badge-main">الجهاز الرئيسي</span>`
        : `<div class="device-controls">
            <button class="btn-status ${dev.is_active ? 'status-disable' : 'status-enable'}"
              onclick="toggleStatus(${dev.id}, ${dev.is_active})">
              ${dev.is_active ? 'تعطيل' : 'تفعيل'}
            </button>
            <button class="icon-btn" title="حذف" onclick="deleteDev(${dev.id})">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor">
                <path d="M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z"/>
              </svg>
            </button>
            <button class="icon-btn" title="تعديل الاسم" data-id="${dev.id}" data-name="${esc(dev.device_name)}"
              onclick="renameDev(this.dataset.id, this.dataset.name)">
              <svg width="19" height="19" viewBox="0 0 24 24" fill="currentColor">
                <path d="M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zM20.71 7.04a1.003 1.003 0 0 0 0-1.42l-2.34-2.34a1.003 1.003 0 0 0-1.42 0l-1.83 1.83 3.75 3.75 1.84-1.82z"/>
              </svg>
            </button>
          </div>`;

      const lastSeen = dev.last_login ? `آخر دخول: ${dev.last_login.replace('T', ' ').slice(0, 16)}` : 'لم يُسجّل دخول بعد';

      card.innerHTML = `
        <div class="device-right">
          <div class="phone-circle">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <rect x="6" y="2" width="12" height="20" rx="2" ry="2"></rect>
              <line x1="12" y1="18" x2="12.01" y2="18"></line>
            </svg>
          </div>
          <div class="device-info">
            <div class="device-name">${esc(dev.device_name)}</div>
            <div class="device-meta">${esc(lastSeen)}</div>
            <div class="device-uuid" title="اضغط للنسخ" data-uuid="${esc(dev.device_uuid)}" onclick="copyUuid(this.dataset.uuid)">${esc(dev.device_uuid)}</div>
          </div>
        </div>
        ${rightControls}
      `;
      list.appendChild(card);
    });
  }

  async function toggleStatus(id, isActive) {
    const endpoint = isActive ? 'deactivate' : 'activate';
    const res = await fetch(`/api/v1/account/device/${endpoint}?device_id=${id}`, {
      method: 'POST',
      headers: getHeaders()
    });
    if (res.ok) loadDevices();
    else {
      const err = await res.json().catch(() => ({}));
      showMsg(err.detail || 'فشل تغيير الحالة');
    }
  }

  async function renameDev(id, oldName) {
    const newName = prompt('أدخل اسم الجهاز الجديد:', oldName);
    if (!newName || newName.trim() === oldName) return;
    const res = await fetch('/api/v1/account/device/rename', {
      method: 'POST',
      headers: getHeaders(),
      body: JSON.stringify({ device_id: Number(id), device_name: newName.trim() })
    });
    if (res.ok) loadDevices();
  }

  async function deleteDev(id) {
    if (!confirm('هل أنت متأكد من حذف هذا الجهاز؟')) return;
    const res = await fetch(`/api/v1/account/device/delete/${id}`, {
      method: 'DELETE',
      headers: getHeaders()
    });
    if (res.ok) loadDevices();
    else {
      const err = await res.json().catch(() => ({}));
      showMsg(err.detail || 'تعذر حذف الجهاز');
    }
  }

  function logout() {
    localStorage.removeItem('x-device-token');
    document.getElementById('devicesList').innerHTML = '';
    document.getElementById('dashboardSection').classList.add('hidden');
    document.getElementById('authSection').classList.remove('hidden');
    document.getElementById('logoutBtn').classList.add('hidden');
  }

  window.onload = () => {
    const saved = localStorage.getItem('last-phone');
    if (saved) document.getElementById('phoneInput').value = saved;
    loadDevices();
  };
</script>
</body>
</html>
"""


@app.get("/")
def root():
    return {"status": "online", "dashboard": "/dashboard", "docs": "/docs", "health": "/health"}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/dashboard", response_class=HTMLResponse)
def control_panel():
    return HTMLResponse(content=DASHBOARD_HTML)


# ==========================================
# 7. مسارات المصادقة (/api/v1/auth/...)
# ==========================================
@app.post("/api/v1/auth/registerV2")
def register_v2(
    payload: RegisterRequest,
    x_device_uuid: str = Header(..., alias="x-device-uuid"),
    x_device_brand: Optional[str] = Header(None, alias="x-device-brand"),
    x_device_os: Optional[str] = Header(None, alias="x-device-os"),
    x_device_is_physical: Optional[bool] = Header(True, alias="x-device-is-physical"),
    db: Session = Depends(get_db),
):
    existing = db.query(User).filter(User.phone == payload.phone.strip()).first()
    if existing:
        raise HTTPException(status_code=400, detail="Phone number already registered")

    otp = generate_otp()
    new_user = User(
        phone=payload.phone.strip(),
        password_hash=hash_password(payload.password),
        otp_code=otp,
        otp_expires_at=utcnow() + timedelta(minutes=5),
    )
    db.add(new_user)
    db.flush()

    raw_token = secrets.token_urlsafe(32)
    first_device = UserDevice(
        user_id=new_user.id,
        device_uuid=x_device_uuid,
        device_token_hash=hash_token(raw_token),
        device_name=payload.device_name.strip() or "Unknown Device",
        device_brand=x_device_brand,
        device_os=x_device_os,
        is_physical=bool(x_device_is_physical),
        is_active=False,
        is_default=True,
    )
    db.add(first_device)
    db.commit()

    resp = {
        "status": "otp_required",
        "message": "Account created. Please verify your device via OTP.",
        "x-device-token": raw_token,
    }
    if DEBUG_OTP:
        resp["debug_otp"] = otp
    return resp


@app.post("/api/v1/auth/login")
def login(
    payload: LoginRequest,
    x_device_uuid: str = Header(..., alias="x-device-uuid"),
    x_device_brand: Optional[str] = Header(None, alias="x-device-brand"),
    x_device_os: Optional[str] = Header(None, alias="x-device-os"),
    x_device_is_physical: Optional[bool] = Header(True, alias="x-device-is-physical"),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.phone == payload.phone.strip()).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid phone or password")

    device = (
        db.query(UserDevice)
        .filter(UserDevice.user_id == user.id, UserDevice.device_uuid == x_device_uuid)
        .first()
    )

    new_token = secrets.token_urlsafe(32)

    if device and device.is_active:
        device.device_token_hash = hash_token(new_token)
        device.last_login = utcnow()
        db.commit()
        return {
            "status": "authenticated",
            "x-device-token": new_token,
            "is_default": device.is_default,
            "device_id": device.id,
        }

    otp = generate_otp()
    user.otp_code = otp
    user.otp_expires_at = utcnow() + timedelta(minutes=5)

    if not device:
        device = UserDevice(
            user_id=user.id,
            device_uuid=x_device_uuid,
            device_token_hash=hash_token(new_token),
            device_name=payload.device_name.strip() or "Unknown Device",
            device_brand=x_device_brand,
            device_os=x_device_os,
            is_physical=bool(x_device_is_physical),
            is_active=False,
            is_default=False,
        )
        db.add(device)
    else:
        device.device_token_hash = hash_token(new_token)

    db.commit()
    resp = {
        "status": "verify_device_required",
        "message": "New or unverified device detected. Verify with OTP.",
        "x-device-token": new_token,
    }
    if DEBUG_OTP:
        resp["debug_otp"] = otp
    return resp


@app.post("/api/v1/auth/verify-by-otp")
def verify_by_otp(
    payload: OtpVerifyRequest,
    x_device_uuid: str = Header(..., alias="x-device-uuid"),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.phone == payload.phone.strip()).first()
    if not user or not user.otp_code:
        raise HTTPException(status_code=400, detail="No pending OTP verification")

    if user.otp_expires_at and utcnow() > user.otp_expires_at:
        raise HTTPException(status_code=400, detail="OTP code has expired")

    if not secrets.compare_digest(user.otp_code, payload.otp_code.strip()):
        raise HTTPException(status_code=400, detail="Invalid OTP code")

    device = (
        db.query(UserDevice)
        .filter(UserDevice.user_id == user.id, UserDevice.device_uuid == x_device_uuid)
        .first()
    )
    if not device:
        raise HTTPException(status_code=404, detail="Device record not found")

    verified_token = secrets.token_urlsafe(32)
    device.is_active = True
    device.device_token_hash = hash_token(verified_token)
    device.last_login = utcnow()
    user.otp_code = None
    user.otp_expires_at = None

    db.commit()
    return {
        "status": "device_verified",
        "x-device-token": verified_token,
        "is_default": device.is_default,
    }


@app.post("/api/v1/auth/change-password")
def change_password(
    payload: ChangePasswordRequest,
    current_device: UserDevice = Depends(get_verified_device),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == current_device.user_id).first()
    if not user or not verify_password(payload.old_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Incorrect old password")

    user.password_hash = hash_password(payload.new_password)

    other_devices = (
        db.query(UserDevice)
        .filter(UserDevice.user_id == user.id, UserDevice.id != current_device.id)
        .all()
    )
    for dev in other_devices:
        dev.is_active = False

    db.commit()
    return {
        "status": "password_updated",
        "other_devices_deactivated": len(other_devices),
    }


# ==========================================
# 8. مسارات إدارة الأجهزة (/api/v1/account/...)
# ==========================================
@app.get("/api/v1/account/devices")
def list_devices(
    q: Optional[str] = Query(default=None, max_length=120),
    current_device: UserDevice = Depends(get_verified_device),
    db: Session = Depends(get_db),
):
    base_q = db.query(UserDevice).filter(UserDevice.user_id == current_device.user_id)

    total = base_q.count()
    active = base_q.filter(UserDevice.is_active.is_(True)).count()
    inactive = total - active

    if q:
        term = f"%{q.strip()}%"
        base_q = base_q.filter(
            (UserDevice.device_name.ilike(term))
            | (UserDevice.device_uuid.ilike(term))
            | (UserDevice.device_brand.ilike(term))
        )

    devices = base_q.order_by(UserDevice.is_default.desc(), UserDevice.id.asc()).all()

    return {
        "stats": {"total": total, "active": active, "inactive": inactive},
        "devices": [
            {
                "id": d.id,
                "device_uuid": d.device_uuid,
                "device_name": d.device_name,
                "device_brand": d.device_brand,
                "device_os": d.device_os,
                "is_physical": d.is_physical,
                "is_active": d.is_active,
                "is_default": d.is_default,
                "is_current": d.id == current_device.id,
                "last_login": d.last_login.isoformat() if d.last_login else None,
            }
            for d in devices
        ],
    }


@app.post("/api/v1/account/device/activate")
def activate_device(
    device_id: int,
    current_device: UserDevice = Depends(get_verified_device),
    db: Session = Depends(get_db),
):
    if not current_device.is_default:
        raise HTTPException(
            status_code=403,
            detail="Only the default device can activate other devices",
        )

    target = (
        db.query(UserDevice)
        .filter(UserDevice.id == device_id, UserDevice.user_id == current_device.user_id)
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="Device not found")

    target.is_active = True
    db.commit()
    return {"status": "device_activated", "device_id": target.id}


@app.post("/api/v1/account/device/deactivate")
def deactivate_device(
    device_id: int,
    current_device: UserDevice = Depends(get_verified_device),
    db: Session = Depends(get_db),
):
    if not current_device.is_default:
        raise HTTPException(
            status_code=403,
            detail="Only the default device can deactivate other devices",
        )
    if device_id == current_device.id:
        raise HTTPException(status_code=400, detail="Cannot deactivate current default device")

    target = (
        db.query(UserDevice)
        .filter(UserDevice.id == device_id, UserDevice.user_id == current_device.user_id)
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="Device not found")

    target.is_active = False
    db.commit()
    return {"status": "device_deactivated", "device_id": target.id}


@app.post("/api/v1/account/device/rename")
def rename_device(
    payload: RenameDeviceRequest,
    current_device: UserDevice = Depends(get_verified_device),
    db: Session = Depends(get_db),
):
    target = (
        db.query(UserDevice)
        .filter(UserDevice.id == payload.device_id, UserDevice.user_id == current_device.user_id)
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="Device not found")

    target.device_name = payload.device_name.strip()
    db.commit()
    return {"status": "device_renamed", "device_id": target.id, "device_name": target.device_name}


@app.post("/api/v1/account/devices/default/confirm")
def confirm_default_device(
    payload: DefaultDeviceRequest,
    current_device: UserDevice = Depends(get_verified_device),
    db: Session = Depends(get_db),
):
    if not current_device.is_default:
        raise HTTPException(
            status_code=403,
            detail="Only the current default device can transfer default status",
        )

    target = (
        db.query(UserDevice)
        .filter(UserDevice.id == payload.target_device_id, UserDevice.user_id == current_device.user_id)
        .first()
    )
    if not target or not target.is_active:
        raise HTTPException(status_code=400, detail="Target device must exist and be active")

    all_devices = db.query(UserDevice).filter(UserDevice.user_id == current_device.user_id).all()
    for dev in all_devices:
        dev.is_default = dev.id == target.id

    db.commit()
    return {"status": "default_device_changed", "new_default_device_id": target.id}


@app.delete("/api/v1/account/device/delete/{device_id}")
def delete_device(
    device_id: int,
    current_device: UserDevice = Depends(get_verified_device),
    db: Session = Depends(get_db),
):
    if not current_device.is_default:
        raise HTTPException(
            status_code=403,
            detail="Only the default device can delete other devices",
        )
    if device_id == current_device.id:
        raise HTTPException(status_code=400, detail="Cannot delete the currently active device")

    target = (
        db.query(UserDevice)
        .filter(UserDevice.id == device_id, UserDevice.user_id == current_device.user_id)
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="Device not found")

    db.delete(target)
    db.commit()
    return {"status": "device_deleted", "deleted_id": device_id}
