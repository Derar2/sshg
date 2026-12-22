import os
import hashlib
import secrets
from datetime import datetime, timedelta
from typing import Optional

from fastapi import FastAPI, Depends, Header, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import (
    create_engine,
    Column,
    Integer,
    String,
    Boolean,
    DateTime,
    ForeignKey,
    UniqueConstraint,
)
from sqlalchemy.orm import declarative_base, sessionmaker, Session, relationship

# ==========================================
# 1. إعداد قاعدة البيانات
# ==========================================
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./devices_auth.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


# ==========================================
# 2. جداول قاعدة البيانات (Models)
# ==========================================
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    phone = Column(String(25), unique=True, index=True, nullable=False)
    password_hash = Column(String(128), nullable=False)
    otp_code = Column(String(10), nullable=True)
    otp_expires_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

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
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="devices")

    __table_args__ = (
        UniqueConstraint("user_id", "device_uuid", name="uq_user_device_uuid"),
    )


Base.metadata.create_all(bind=engine)


# ==========================================
# 3. تهيئة تطبيق FastAPI
# ==========================================
app = FastAPI(
    title="Device-Bound Authentication & Management API",
    version="1.1.0",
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


def hash_value(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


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
# 5. طبقة التحقق من الجهاز الموثق
# ==========================================
def get_verified_device(
    x_device_uuid: str = Header(..., alias="x-device-uuid"),
    x_device_token: str = Header(..., alias="x-device-token"),
    db: Session = Depends(get_db),
) -> UserDevice:
    token_hashed = hash_value(x_device_token)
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
# 6. مسار فحص الخادم + صفحة التحكم HTML
# ==========================================
@app.get("/")
def root():
    return {
        "status": "online",
        "service": "Device Binding & Auth API",
        "dashboard": "/dashboard",
        "docs": "/docs",
    }


DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>لوحة إدارة الأجهزة والمصادقة</title>
  <style>
    :root {
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --primary: #3b82f6;
      --primary-hover: #2563eb;
      --success: #10b981;
      --warning: #f59e0b;
      --danger: #ef4444;
    }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body {
      margin: 0; padding: 20px; background: var(--bg); color: var(--text);
      line-height: 1.6;
    }
    .container { max-width: 960px; margin: 0 auto; }
    header {
      display: flex; justify-content: space-between; align-items: center;
      flex-wrap: wrap; gap: 12px; margin-bottom: 24px;
      padding-bottom: 16px; border-bottom: 1px solid var(--border);
    }
    h1 { margin: 0; font-size: 1.4rem; }
    .badge {
      padding: 4px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 600;
    }
    .badge-green { background: rgba(16, 185, 129, 0.15); color: #34d399; }
    .badge-yellow { background: rgba(245, 158, 11, 0.15); color: #fbbf24; }
    .badge-blue { background: rgba(59, 130, 246, 0.15); color: #60a5fa; }
    .badge-red { background: rgba(239, 68, 68, 0.15); color: #f87171; }
    .card {
      background: var(--card); border: 1px solid var(--border);
      border-radius: 12px; padding: 20px; margin-bottom: 20px;
    }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    @media (max-width: 700px) { .grid-2 { grid-template-columns: 1fr; } }
    label { display: block; font-size: 0.85rem; color: var(--muted); margin-bottom: 6px; }
    input {
      width: 100%; padding: 10px 12px; border-radius: 8px;
      border: 1px solid var(--border); background: #0f172a; color: var(--text);
      margin-bottom: 12px; font-size: 0.95rem;
    }
    button {
      padding: 9px 14px; border: none; border-radius: 8px; cursor: pointer;
      font-weight: 600; font-size: 0.88rem; transition: 0.2s;
    }
    .btn-primary { background: var(--primary); color: white; }
    .btn-primary:hover { background: var(--primary-hover); }
    .btn-success { background: var(--success); color: #052e16; }
    .btn-warning { background: var(--warning); color: #451a03; }
    .btn-danger { background: var(--danger); color: white; }
    .btn-outline { background: transparent; border: 1px solid var(--border); color: var(--text); }
    .btn-sm { padding: 6px 10px; font-size: 0.8rem; }
    .alert {
      padding: 12px 16px; border-radius: 8px; margin-bottom: 16px; display: none;
      font-size: 0.9rem;
    }
    .alert-info { background: rgba(59, 130, 246, 0.15); border: 1px solid #3b82f6; color: #93c5fd; }
    .alert-err { background: rgba(239, 68, 68, 0.15); border: 1px solid #ef4444; color: #fca5a5; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; }
    th, td {
      padding: 12px 10px; text-align: right; border-bottom: 1px solid var(--border);
      font-size: 0.9rem;
    }
    th { color: var(--muted); font-weight: 600; }
    .actions { display: flex; flex-wrap: wrap; gap: 6px; }
    code {
      background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 0.82rem; color: #38bdf8;
    }
    .hidden { display: none; }
  </style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>🛡️ لوحة التحكم في الأجهزة المرتبطة</h1>
      <small style="color: var(--muted);">UUID الحالي: <code id="currentUuidDisplay">...</code></small>
    </div>
    <div>
      <button class="btn-outline btn-sm" onclick="logout()">تسجيل الخروج</button>
    </div>
  </header>

  <div id="alertBox" class="alert"></div>

  <!-- قسم المصادقة -->
  <div id="authSection" class="grid-2">
    <div class="card">
      <h3 style="margin-top:0;">تسجيل الدخول أو إنشاء حساب</h3>
      <label>رقم الهاتف</label>
      <input type="text" id="phoneInput" placeholder="770000000" />
      <label>كلمة المرور</label>
      <input type="password" id="passInput" placeholder="••••••••" />
      <label>اسم هذا الجهاز</label>
      <input type="text" id="devNameInput" value="لوحة تحكم المتصفح" />
      <div style="display:flex; gap:10px;">
        <button class="btn-primary" onclick="authAction('login')">تسجيل الدخول</button>
        <button class="btn-outline" onclick="authAction('registerV2')">حساب جديد</button>
      </div>
    </div>

    <div class="card">
      <h3 style="margin-top:0;">التحقق من الجهاز عبر OTP</h3>
      <p style="font-size:0.85rem; color:var(--muted);">
        إذا كان هذا الجهاز جديداً أو غير مفعّل، أدخل رمز التحقق المرسل لتفعيل الجلسة:
      </p>
      <label>رمز التحقق (6 أرقام)</label>
      <input type="text" id="otpInput" placeholder="123456" />
      <button class="btn-success" onclick="verifyOtp()">تفعيل الجهاز</button>
    </div>
  </div>

  <!-- قسم إدارة الأجهزة -->
  <div id="devicesSection" class="card hidden">
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
      <h3 style="margin:0;">📱 الأجهزة المرتبطة بالحساب</h3>
      <button class="btn-primary btn-sm" onclick="loadDevices()">🔄 تحديث القائمة</button>
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>اسم الجهاز</th>
            <th>المعرّف (UUID)</th>
            <th>الحالة</th>
            <th>الصلاحية</th>
            <th>الإجراءات</th>
          </tr>
        </thead>
        <tbody id="devicesTableBody"></tbody>
      </table>
    </div>
  </div>
</div>

<script>
  // توليد أو استرجاع UUID ثابت للمتصفح
  let deviceUuid = localStorage.getItem('x-device-uuid');
  if (!deviceUuid) {
    deviceUuid = 'web-' + crypto.randomUUID();
    localStorage.setItem('x-device-uuid', deviceUuid);
  }
  document.getElementById('currentUuidDisplay').textContent = deviceUuid;

  function showAlert(msg, isError = false) {
    const box = document.getElementById('alertBox');
    box.textContent = msg;
    box.className = 'alert ' + (isError ? 'alert-err' : 'alert-info');
    box.style.display = 'block';
  }

  function getHeaders() {
    const headers = {
      'Content-Type': 'application/json',
      'x-device-uuid': deviceUuid,
      'x-device-brand': 'WebBrowser',
      'x-device-os': navigator.platform || 'Web',
      'x-device-is-physical': 'true'
    };
    const token = localStorage.getItem('x-device-token');
    if (token) headers['x-device-token'] = token;
    return headers;
  }

  async function authAction(endpoint) {
    const phone = document.getElementById('phoneInput').value.trim();
    const password = document.getElementById('passInput').value;
    const device_name = document.getElementById('devNameInput').value.trim() || 'Web Dashboard';

    if (!phone || !password) return showAlert('يرجى إدخال رقم الهاتف وكلمة المرور', true);
    localStorage.setItem('last-phone', phone);

    try {
      const res = await fetch(`/api/v1/auth/${endpoint}`, {
        method: 'POST',
        headers: getHeaders(),
        body: JSON.stringify({ phone, password, device_name })
      });
      const data = await res.json();
      if (!res.ok) return showAlert(data.detail || 'حدث خطأ في العملية', true);

      if (data['x-device-token']) {
        localStorage.setItem('x-device-token', data['x-device-token']);
      }

      if (data.status === 'authenticated') {
        showAlert('تم تسجيل الدخول بنجاح!');
        loadDevices();
      } else {
        const otpHint = data.debug_otp ? ` (رمز التجربة: ${data.debug_otp})` : '';
        showAlert(`${data.message}${otpHint}`);
        if (data.debug_otp) document.getElementById('otpInput').value = data.debug_otp;
      }
    } catch (e) {
      showAlert('تعذر الاتصال بالخادم', true);
    }
  }

  async function verifyOtp() {
    const phone = document.getElementById('phoneInput').value.trim() || localStorage.getItem('last-phone');
    const otp_code = document.getElementById('otpInput').value.trim();
    if (!phone || !otp_code) return showAlert('أدخل رقم الهاتف ورمز OTP', true);

    try {
      const res = await fetch('/api/v1/auth/verify-by-otp', {
        method: 'POST',
        headers: getHeaders(),
        body: JSON.stringify({ phone, otp_code })
      });
      const data = await res.json();
      if (!res.ok) return showAlert(data.detail || 'رمز التحقق غير صحيح', true);

      localStorage.setItem('x-device-token', data['x-device-token']);
      showAlert('تم توثيق الجهاز وتفعيله بنجاح!');
      loadDevices();
    } catch (e) {
      showAlert('تعذر الاتصال بالخادم', true);
    }
  }

  async function loadDevices() {
    const token = localStorage.getItem('x-device-token');
    if (!token) return;

    try {
      const res = await fetch('/api/v1/account/devices', { headers: getHeaders() });
      const data = await res.json();
      if (!res.ok) {
        document.getElementById('devicesSection').classList.add('hidden');
        return;
      }

      document.getElementById('devicesSection').classList.remove('hidden');
      const tbody = document.getElementById('devicesTableBody');
      tbody.innerHTML = '';

      data.devices.forEach(dev => {
        const statusBadge = dev.is_active
          ? '<span class="badge badge-green">مفعّل</span>'
          : '<span class="badge badge-red">موقوف</span>';
        const roleBadge = dev.is_default
          ? '<span class="badge badge-blue">افتراضي (رئيسي)</span>'
          : '<span class="badge badge-yellow">فرعي</span>';
        const currentTag = dev.is_current ? ' <strong>(هذا الجهاز)</strong>' : '';

        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td>${dev.id}</td>
          <td>${dev.device_name}${currentTag}<br><small style="color:var(--muted)">${dev.device_brand || ''} ${dev.device_os || ''}</small></td>
          <td><code>${dev.device_uuid.slice(0, 14)}...</code></td>
          <td>${statusBadge}</td>
          <td>${roleBadge}</td>
          <td class="actions">
            ${!dev.is_active ? `<button class="btn-success btn-sm" onclick="deviceCmd('/api/v1/account/device/activate?device_id=${dev.id}')">تفعيل</button>` : ''}
            ${dev.is_active && !dev.is_current ? `<button class="btn-warning btn-sm" onclick="deviceCmd('/api/v1/account/device/deactivate?device_id=${dev.id}')">إيقاف</button>` : ''}
            ${dev.is_active && !dev.is_default ? `<button class="btn-primary btn-sm" onclick="setDefault(${dev.id})">تعيين كافتراضي</button>` : ''}
            <button class="btn-outline btn-sm" onclick="renameDevice(${dev.id}, '${dev.device_name}')">تسمية</button>
            ${!dev.is_current ? `<button class="btn-danger btn-sm" onclick="deleteDevice(${dev.id})">حذف</button>` : ''}
          </td>
        `;
        tbody.appendChild(tr);
      });
    } catch (e) {
      showAlert('خطأ أثناء جلب قائمة الأجهزة', true);
    }
  }

  async function deviceCmd(url) {
    const res = await fetch(url, { method: 'POST', headers: getHeaders() });
    const data = await res.json();
    if (!res.ok) return showAlert(data.detail || 'فشلت العملية', true);
    showAlert('تم تنفيذ الإجراء بنجاح');
    loadDevices();
  }

  async function setDefault(target_device_id) {
    const res = await fetch('/api/v1/account/devices/default/confirm', {
      method: 'POST',
      headers: getHeaders(),
      body: JSON.stringify({ target_device_id })
    });
    const data = await res.json();
    if (!res.ok) return showAlert(data.detail || 'فشل تغيير الجهاز الافتراضي', true);
    showAlert('تم تعيين الجهاز كافتراضي');
    loadDevices();
  }

  async function renameDevice(device_id, oldName) {
    const newName = prompt('أدخل الاسم الجديد للجهاز:', oldName);
    if (!newName || newName.trim() === oldName) return;
    const res = await fetch('/api/v1/account/device/rename', {
      method: 'POST',
      headers: getHeaders(),
      body: JSON.stringify({ device_id, device_name: newName.trim() })
    });
    if (res.ok) {
      showAlert('تم تغيير اسم الجهاز');
      loadDevices();
    }
  }

  async function deleteDevice(device_id) {
    if (!confirm('هل أنت متأكد من حذف هذا الجهاز نهائياً؟')) return;
    const res = await fetch(`/api/v1/account/device/delete/${device_id}`, {
      method: 'DELETE',
      headers: getHeaders()
    });
    const data = await res.json();
    if (!res.ok) return showAlert(data.detail || 'فشل حذف الجهاز', true);
    showAlert('تم حذف الجهاز');
    loadDevices();
  }

  function logout() {
    localStorage.removeItem('x-device-token');
    document.getElementById('devicesSection').classList.add('hidden');
    showAlert('تم تسجيل الخروج من الجلسة الحالية');
  }

  // محاولة تحميل الأجهزة تلقائياً عند فتح الصفحة إذا كان هناك توكن محفوظ
  window.onload = () => {
    const savedPhone = localStorage.getItem('last-phone');
    if (savedPhone) document.getElementById('phoneInput').value = savedPhone;
    loadDevices();
  };
</script>
</body>
</html>
"""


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
    existing = db.query(User).filter(User.phone == payload.phone).first()
    if existing:
        raise HTTPException(status_code=400, detail="Phone number already registered")

    otp = generate_otp()
    new_user = User(
        phone=payload.phone,
        password_hash=hash_value(payload.password),
        otp_code=otp,
        otp_expires_at=datetime.utcnow() + timedelta(minutes=5),
    )
    db.add(new_user)
    db.flush()

    raw_token = secrets.token_urlsafe(32)
    first_device = UserDevice(
        user_id=new_user.id,
        device_uuid=x_device_uuid,
        device_token_hash=hash_value(raw_token),
        device_name=payload.device_name,
        device_brand=x_device_brand,
        device_os=x_device_os,
        is_physical=bool(x_device_is_physical),
        is_active=False,
        is_default=True,
    )
    db.add(first_device)
    db.commit()

    return {
        "status": "otp_required",
        "message": "Account created. Please verify your device via OTP.",
        "x-device-token": raw_token,
        "debug_otp": otp,
    }


@app.post("/api/v1/auth/login")
def login(
    payload: LoginRequest,
    x_device_uuid: str = Header(..., alias="x-device-uuid"),
    x_device_brand: Optional[str] = Header(None, alias="x-device-brand"),
    x_device_os: Optional[str] = Header(None, alias="x-device-os"),
    x_device_is_physical: Optional[bool] = Header(True, alias="x-device-is-physical"),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.phone == payload.phone).first()
    if not user or user.password_hash != hash_value(payload.password):
        raise HTTPException(status_code=401, detail="Invalid phone or password")

    device = (
        db.query(UserDevice)
        .filter(
            UserDevice.user_id == user.id,
            UserDevice.device_uuid == x_device_uuid,
        )
        .first()
    )

    new_token = secrets.token_urlsafe(32)

    if device and device.is_active:
        device.device_token_hash = hash_value(new_token)
        device.last_login = datetime.utcnow()
        db.commit()
        return {
            "status": "authenticated",
            "x-device-token": new_token,
            "is_default": device.is_default,
            "device_id": device.id,
        }

    otp = generate_otp()
    user.otp_code = otp
    user.otp_expires_at = datetime.utcnow() + timedelta(minutes=5)

    if not device:
        device = UserDevice(
            user_id=user.id,
            device_uuid=x_device_uuid,
            device_token_hash=hash_value(new_token),
            device_name=payload.device_name,
            device_brand=x_device_brand,
            device_os=x_device_os,
            is_physical=bool(x_device_is_physical),
            is_active=False,
            is_default=False,
        )
        db.add(device)
    else:
        device.device_token_hash = hash_value(new_token)

    db.commit()
    return {
        "status": "verify_device_required",
        "message": "New or unverified device detected. Verify with OTP.",
        "x-device-token": new_token,
        "debug_otp": otp,
    }


@app.post("/api/v1/auth/verify-by-otp")
def verify_by_otp(
    payload: OtpVerifyRequest,
    x_device_uuid: str = Header(..., alias="x-device-uuid"),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.phone == payload.phone).first()
    if not user or not user.otp_code:
        raise HTTPException(status_code=400, detail="No pending OTP verification")

    if user.otp_expires_at and datetime.utcnow() > user.otp_expires_at:
        raise HTTPException(status_code=400, detail="OTP code has expired")

    if user.otp_code != payload.otp_code:
        raise HTTPException(status_code=400, detail="Invalid OTP code")

    device = (
        db.query(UserDevice)
        .filter(
            UserDevice.user_id == user.id,
            UserDevice.device_uuid == x_device_uuid,
        )
        .first()
    )
    if not device:
        raise HTTPException(status_code=404, detail="Device record not found")

    verified_token = secrets.token_urlsafe(32)
    device.is_active = True
    device.device_token_hash = hash_value(verified_token)
    device.last_login = datetime.utcnow()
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
    if not user or user.password_hash != hash_value(payload.old_password):
        raise HTTPException(status_code=400, detail="Incorrect old password")

    user.password_hash = hash_value(payload.new_password)

    other_devices = (
        db.query(UserDevice)
        .filter(
            UserDevice.user_id == user.id,
            UserDevice.id != current_device.id,
        )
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
# 8. مسارات إدارة الأجهزة (/api/v1/account/devices/...)
# ==========================================
@app.get("/api/v1/account/devices")
def list_devices(
    current_device: UserDevice = Depends(get_verified_device),
    db: Session = Depends(get_db),
):
    devices = (
        db.query(UserDevice)
        .filter(UserDevice.user_id == current_device.user_id)
        .order_by(UserDevice.is_default.desc(), UserDevice.id.asc())
        .all()
    )
    return {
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
        ]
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
        .filter(
            UserDevice.id == device_id,
            UserDevice.user_id == current_device.user_id,
        )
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
        .filter(
            UserDevice.id == device_id,
            UserDevice.user_id == current_device.user_id,
        )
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
        .filter(
            UserDevice.id == payload.device_id,
            UserDevice.user_id == current_device.user_id,
        )
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="Device not found")

    target.device_name = payload.device_name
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
        .filter(
            UserDevice.id == payload.target_device_id,
            UserDevice.user_id == current_device.user_id,
        )
        .first()
    )
    if not target or not target.is_active:
        raise HTTPException(status_code=400, detail="Target device must exist and be active")

    all_devices = db.query(UserDevice).filter(UserDevice.user_id == current_device.user_id).all()
    for dev in all_devices:
        dev.is_default = (dev.id == target.id)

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
        .filter(
            UserDevice.id == device_id,
            UserDevice.user_id == current_device.user_id,
        )
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="Device not found")

    db.delete(target)
    db.commit()
    return {"status": "device_deleted", "deleted_id": device_id}
