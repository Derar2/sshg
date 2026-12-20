import sqlite3
from typing import Optional
from fastapi import FastAPI, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

app = FastAPI(title="Unified Devices Dashboard & API")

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

class DeviceBulkRegister(BaseModel):
    data: list[dict]
    message: Optional[str] = None
    is_success: Optional[bool] = True


def upsert_device(conn, dev: dict):
    """
    يدمج جهازاً واحداً في قاعدة البيانات.
    يقبل المفاتيح: id, name, deviceId/device_id, serialNumber/serial,
    is_default/isDefault, is_active.
    """
    device_id = dev.get("deviceId") or dev.get("device_id")
    if not device_id:
        return None

    name = dev.get("name") or "بدون اسم"
    serial = dev.get("serialNumber") or dev.get("serial") or "-"
    is_default = 1 if (dev.get("is_default") or dev.get("isDefault")) else 0
    is_active = 1 if dev.get("is_active", True) is not False else 0

    existing = conn.execute(
        "SELECT * FROM devices WHERE deviceId = ?", (device_id,)
    ).fetchone()

    if existing:
        conn.execute(
            "UPDATE devices SET name = ?, serialNumber = ?, is_default = ?, is_active = ? WHERE deviceId = ?",
            (name, serial, is_default, is_active, device_id),
        )
        return existing["id"]

    cur = conn.execute(
        "INSERT INTO devices (name, deviceId, serialNumber, is_default, is_active) VALUES (?, ?, ?, ?, ?)",
        (name, device_id, serial, is_default, is_active),
    )
    return cur.lastrowid


# ==========================================
# 1. واجهة لوحة التحكم المدمجة (HTML + CSS + JS)
# ==========================================
DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>لوحة التحكم — إدارة الأجهزة والمعرّفات</title>
  <style>
    :root {
      --bg: #f1f5f9;
      --card: #ffffff;
      --primary: #1d4ed8;
      --primary-hover: #1e40af;
      --success: #15803d;
      --success-bg: #dcfce7;
      --danger: #b91c1c;
      --danger-bg: #fee2e2;
      --warning: #b45309;
      --warning-bg: #fef3c7;
      --text: #0f172a;
      --muted: #64748b;
      --border: #e2e8f0;
    }

    * { box-sizing: border-box; font-family: system-ui, -apple-system, "Segoe UI", Tahoma, sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); padding: 20px; }
    .container { max-width: 1200px; margin: 0 auto; }

    .header {
      display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
      background: var(--card); padding: 18px 22px; border-radius: 12px;
      border: 1px solid var(--border); margin-bottom: 16px;
    }
    .header h1 { margin: 0; font-size: 1.3rem; }
    .header p { margin: 4px 0 0; color: var(--muted); font-size: 0.88rem; }
    .header-actions { display: flex; gap: 8px; flex-wrap: wrap; }

    .config-panel {
      background: var(--card); padding: 16px 20px; border-radius: 12px;
      border: 1px solid var(--border); margin-bottom: 16px;
      display: grid; grid-template-columns: 1.5fr 1.5fr auto auto; gap: 10px; align-items: end;
    }
    @media (max-width: 850px) { .config-panel { grid-template-columns: 1fr; } }
    .field-group label { display: block; font-size: 0.8rem; color: var(--muted); margin-bottom: 4px; font-weight: 600; }
    .field-group input, .field-group select {
      width: 100%; padding: 8px 12px; border: 1px solid var(--border);
      border-radius: 8px; font-size: 0.88rem; outline: none; background: #f8fafc;
    }
    .field-group input:focus { border-color: var(--primary); background: #fff; }

    .stats-grid {
      display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-bottom: 16px;
    }
    @media (max-width: 650px) { .stats-grid { grid-template-columns: 1fr; } }
    .stat-card {
      background: var(--card); padding: 16px 20px; border-radius: 12px;
      border: 1px solid var(--border);
    }
    .stat-card .label { font-size: 0.82rem; color: var(--muted); }
    .stat-card .value { font-size: 1.4rem; font-weight: 700; margin-top: 4px; }

    .btn {
      padding: 8px 14px; border-radius: 8px; border: 1px solid transparent;
      cursor: pointer; font-size: 0.84rem; font-weight: 600; transition: 0.15s; white-space: nowrap;
    }
    .btn-primary { background: var(--primary); color: #fff; }
    .btn-primary:hover { background: var(--primary-hover); }
    .btn-outline { background: #fff; border-color: var(--border); color: var(--text); }
    .btn-outline:hover { background: #f8fafc; }
    .btn-danger { background: var(--danger-bg); color: var(--danger); }
    .btn-danger:hover { background: #fecaca; }
    .btn-copy {
      padding: 2px 7px; font-size: 0.75rem; background: #f1f5f9;
      border: 1px solid var(--border); border-radius: 6px; cursor: pointer; color: var(--muted);
    }
    .btn-copy:hover { background: #e2e8f0; color: var(--text); }

    .card {
      background: var(--card); border-radius: 12px;
      border: 1px solid var(--border); overflow-x: auto;
    }
    table { width: 100%; border-collapse: collapse; text-align: right; }
    th, td { padding: 13px 16px; border-bottom: 1px solid var(--border); font-size: 0.9rem; vertical-align: middle; }
    th { background: #f8fafc; color: var(--muted); font-weight: 600; font-size: 0.83rem; }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: #f8fafc; }

    .id-cell { display: flex; align-items: center; gap: 6px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.83rem; color: #334155; direction: ltr; }

    .badge {
      display: inline-block; padding: 3px 9px; border-radius: 999px;
      font-size: 0.76rem; font-weight: 600;
    }
    .badge-default { background: var(--warning-bg); color: var(--warning); }
    .badge-active { background: var(--success-bg); color: var(--success); }
    .badge-inactive { background: #f1f5f9; color: var(--muted); }

    .actions { display: flex; gap: 6px; flex-wrap: wrap; }

    .status-bar {
      margin-bottom: 14px; padding: 10px 14px; border-radius: 8px;
      font-size: 0.86rem; display: none;
    }
    .status-bar.show { display: block; }
    .status-error { background: var(--danger-bg); color: var(--danger); }
    .status-success { background: var(--success-bg); color: var(--success); }
    .status-info { background: #dbeafe; color: #1e40af; }

    .panel-box {
      margin-top: 16px; background: var(--card); border: 1px solid var(--border);
      border-radius: 12px; padding: 14px 18px;
    }
    .panel-box summary { cursor: pointer; font-size: 0.88rem; font-weight: 600; color: var(--text); }
    textarea.json-input {
      width: 100%; height: 130px; margin-top: 10px; padding: 10px;
      border-radius: 8px; border: 1px solid var(--border);
      font-family: ui-monospace, monospace; font-size: 0.82rem; direction: ltr;
    }
    pre {
      background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 8px;
      overflow-x: auto; font-size: 0.8rem; direction: ltr; text-align: left; margin-top: 10px;
    }
  </style>
</head>
<body>

<div class="container">
  <div class="header">
    <div>
      <h1>لوحة التحكم الموحدة — إدارة الأجهزة والمعرّفات</h1>
      <p>متصلة مباشرة بالخادم المدمج (<code>is_success</code> / <code>data</code> / <code>message</code>)</p>
    </div>
    <div class="header-actions">
      <button class="btn btn-outline" onclick="exportCSV()">تصدير CSV</button>
      <button class="btn btn-primary" onclick="loadDevices()">↻ تحديث القائمة</button>
    </div>
  </div>

  <div class="config-panel">
    <div class="field-group">
      <label>رابط الخادم (Base URL - تلقائي)</label>
      <input type="text" id="baseHostInput" dir="ltr" />
    </div>
    <div class="field-group">
      <label>رمز المصادقة (Bearer Token - اختياري)</label>
      <input type="password" id="tokenInput" placeholder="ألصق رمز الجلسة هنا إذا كان مفعّلاً..." dir="ltr" />
    </div>
    <div class="field-group">
      <label>وضع التشغيل</label>
      <select id="modeSelect" onchange="saveConfigAndReload()">
        <option value="live">اتصال حي (Live API)</option>
        <option value="mock">تجريبي / يدوي</option>
      </select>
    </div>
    <button class="btn btn-outline" onclick="saveConfigAndReload()">حفظ وتطبيق</button>
  </div>

  <div id="statusBar" class="status-bar"></div>

  <div class="stats-grid">
    <div class="stat-card">
      <div class="label">إجمالي الأجهزة المسجلة</div>
      <div class="value" id="statTotal">0</div>
    </div>
    <div class="stat-card">
      <div class="label">الأجهزة المفعّلة</div>
      <div class="value" id="statActive" style="color: var(--success);">0</div>
    </div>
    <div class="stat-card">
      <div class="label">الجهاز الافتراضي</div>
      <div class="value" id="statDefault" style="font-size: 1.05rem; color: var(--primary);">-</div>
    </div>
  </div>

  <div class="card">
    <table>
      <thead>
        <tr>
          <th>#</th>
          <th>اسم الجهاز (<code>name</code>)</th>
          <th>المعرّف الفريد (<code>id</code>)</th>
          <th>معرّف الجهاز (<code>deviceId</code>)</th>
          <th>الرقم التسلسلي (<code>serialNumber</code>)</th>
          <th>الحالة</th>
          <th>الإجراءات</th>
        </tr>
      </thead>
      <tbody id="devicesTableBody">
        <tr><td colspan="7" style="text-align:center; color:var(--muted);">جاري جلب البيانات...</td></tr>
      </tbody>
    </table>
  </div>

  <details class="panel-box">
    <summary>لصق استجابة JSON يدوياً لعرضها في الجدول فوراً</summary>
    <textarea id="manualJsonInput" class="json-input" placeholder='{"is_success": true, "message": "OK", "data": [{"id": 101, "name": "My Phone", "deviceId": "...", "is_default": true}]}'></textarea>
    <div style="margin-top:8px;">
      <button class="btn btn-primary" onclick="loadManualJson()">عرض البيانات في الجدول</button>
    </div>
  </details>

  <details class="panel-box">
    <summary>عرض استجابة الخادم الخام (Raw JSON Response)</summary>
    <pre id="rawJsonOutput">{}</pre>
  </details>
</div>

<script>
  const ENDPOINTS = {
    list: "/api/v1/account/devices",
    rename: "/api/v1/account/device/rename",
    activate: "/api/v1/account/device/activate",
    deactivate: "/api/v1/account/device/deactivate",
    delete: "/api/v1/account/device/delete",
    setDefault: "/api/v1/account/devices/default/request"
  };

  let currentList = [];

  let mockResponse = {
    is_success: true,
    message: "بيانات تجريبية",
    data: [
      { id: 101, name: "Redmi Note 9", deviceId: "e84168b50406", serialNumber: "SN-9928174", is_default: true, is_active: true },
      { id: 102, name: "Dell Latitude 7400", deviceId: "a91f30c22810", serialNumber: "SN-4410923", is_default: false, is_active: true }
    ]
  };

  function initConfig() {
    const defaultOrigin = window.location.origin;
    const savedHost = localStorage.getItem("qtb_base_host");
    const savedToken = localStorage.getItem("qtb_token");
    const savedMode = localStorage.getItem("qtb_mode");

    document.getElementById("baseHostInput").value = savedHost || defaultOrigin;
    if (savedToken) document.getElementById("tokenInput").value = savedToken;
    if (savedMode) document.getElementById("modeSelect").value = savedMode;
  }

  function saveConfigAndReload() {
    localStorage.setItem("qtb_base_host", document.getElementById("baseHostInput").value.trim());
    localStorage.setItem("qtb_token", document.getElementById("tokenInput").value.trim());
    localStorage.setItem("qtb_mode", document.getElementById("modeSelect").value);
    showStatus("تم حفظ الإعدادات وتحديث القائمة.", "info");
    loadDevices();
  }

  function getConfig() {
    return {
      baseHost: document.getElementById("baseHostInput").value.trim().replace(/\/+$/, ""),
      token: document.getElementById("tokenInput").value.trim(),
      isMock: document.getElementById("modeSelect").value === "mock"
    };
  }

  function showStatus(msg, type = "info") {
    const bar = document.getElementById("statusBar");
    bar.textContent = msg;
    bar.className = `status-bar show status-${type}`;
    setTimeout(() => bar.classList.remove("show"), 4500);
  }

  function copyText(text) {
    if (!text || text === "-") return;
    navigator.clipboard.writeText(String(text));
    showStatus(`تم نسخ المعرّف: ${text}`, "info");
  }

  function renderIdCell(val) {
    const display = (val !== undefined && val !== null && val !== "") ? val : "-";
    return `
      <div class="id-cell">
        <span class="mono">${display}</span>
        ${display !== "-" ? `<button class="btn-copy" onclick="copyText('${display}')">نسخ</button>` : ""}
      </div>
    `;
  }

  function renderPayload(payload) {
    const tbody = document.getElementById("devicesTableBody");
    document.getElementById("rawJsonOutput").textContent = JSON.stringify(payload, null, 2);

    const list = Array.isArray(payload.data) ? payload.data : (Array.isArray(payload) ? payload : []);
    currentList = list;

    document.getElementById("statTotal").textContent = list.length;
    document.getElementById("statActive").textContent = list.filter(d => d.is_active !== false).length;
    const defaultDev = list.find(d => d.is_default === true || d.isDefault === true);
    document.getElementById("statDefault").textContent = defaultDev
      ? `${defaultDev.name || "جهاز"} (id: ${defaultDev.id})`
      : "غير محدد";

    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; color:var(--muted);">المصفوفة data فارغة — لا توجد أجهزة مسجلة بعد.</td></tr>`;
      return;
    }

    tbody.innerHTML = list.map((dev, idx) => {
      const id = dev.id ?? "-";
      const name = dev.name ?? "بدون اسم";
      const deviceId = dev.deviceId ?? dev.device_id ?? "-";
      const serial = dev.serialNumber ?? dev.serial ?? "-";
      const isDefault = Boolean(dev.is_default ?? dev.isDefault ?? false);
      const isActive = dev.is_active !== false;

      return `
        <tr>
          <td>${idx + 1}</td>
          <td>
            <strong>${name}</strong>
            ${isDefault ? '<span class="badge badge-default" style="margin-right:6px;">افتراضي</span>' : ''}
          </td>
          <td>${renderIdCell(id)}</td>
          <td>${renderIdCell(deviceId)}</td>
          <td>${renderIdCell(serial)}</td>
          <td>
            <span class="badge ${isActive ? 'badge-active' : 'badge-inactive'}">
              ${isActive ? 'مفعّل' : 'موقوف'}
            </span>
          </td>
          <td>
            <div class="actions">
              <button class="btn btn-outline" onclick="renameDevice('${id}', '${name}')">تعديل الاسم</button>
              ${!isDefault ? `<button class="btn btn-outline" onclick="setDefaultDevice('${id}')">تعيين كافتراضي</button>` : ''}
              <button class="btn btn-outline" onclick="toggleDevice('${id}', ${isActive})">
                ${isActive ? 'إيقاف' : 'تفعيل'}
              </button>
              <button class="btn btn-danger" onclick="deleteDevice('${id}')">حذف</button>
            </div>
          </td>
        </tr>
      `;
    }).join("");
  }

  function loadManualJson() {
    try {
      const raw = document.getElementById("manualJsonInput").value.trim();
      if (!raw) return;
      const parsed = JSON.parse(raw);
      mockResponse = parsed;
      document.getElementById("modeSelect").value = "mock";
      renderPayload(parsed);
      showStatus(parsed.message || "تم تحميل وعرض البيانات بنجاح.", "success");
    } catch (e) {
      showStatus("صيغة JSON غير صالحة.", "error");
    }
  }

  async function apiRequest(path, method = "GET", body = null) {
    const { baseHost, token } = getConfig();
    const headers = { "Content-Type": "application/json", "Accept": "application/json" };
    if (token) headers["Authorization"] = `Bearer ${token}`;

    const options = { method, headers };
    if (body) options.body = JSON.stringify(body);

    const response = await fetch(`${baseHost}${path}`, options);
    const json = await response.json().catch(() => ({}));

    if (!response.ok || json.is_success === false) {
      throw new Error(json.message || `خطأ من الخادم (HTTP ${response.status})`);
    }
    return json;
  }

  async function loadDevices() {
    const { isMock } = getConfig();
    try {
      const payload = isMock ? mockResponse : await apiRequest(ENDPOINTS.list, "GET");
      renderPayload(payload);
    } catch (err) {
      showStatus(`تعذر الاتصال بالخادم: ${err.message}`, "error");
    }
  }

  async function renameDevice(id, currentName) {
    const newName = prompt("أدخل الاسم الجديد للجهاز:", currentName);
    if (!newName || newName.trim() === currentName) return;
    const payloadBody = { id: isNaN(id) ? id : Number(id), name: newName.trim() };

    try {
      if (getConfig().isMock) {
        mockResponse.data = mockResponse.data.map(d =>
          String(d.id) === String(id) ? { ...d, name: payloadBody.name } : d
        );
        showStatus("تم تحديث اسم الجهاز بنجاح.", "success");
        return loadDevices();
      }
      const res = await apiRequest(ENDPOINTS.rename, "POST", payloadBody);
      showStatus(res.message || "تم تحديث اسم الجهاز بنجاح.", "success");
      loadDevices();
    } catch (err) {
      showStatus(err.message, "error");
    }
  }

  async function setDefaultDevice(id) {
    const payloadBody = { id: isNaN(id) ? id : Number(id) };
    try {
      if (getConfig().isMock) {
        mockResponse.data = mockResponse.data.map(d => ({ ...d, is_default: String(d.id) === String(id) }));
        showStatus("تم تعيين الجهاز كافتراضي.", "success");
        return loadDevices();
      }
      const res = await apiRequest(ENDPOINTS.setDefault, "POST", payloadBody);
      showStatus(res.message || "تم تعيين الجهاز الافتراضي.", "success");
      loadDevices();
    } catch (err) {
      showStatus(err.message, "error");
    }
  }

  async function toggleDevice(id, currentlyActive) {
    const endpoint = currentlyActive ? ENDPOINTS.deactivate : ENDPOINTS.activate;
    const payloadBody = { id: isNaN(id) ? id : Number(id) };
    try {
      if (getConfig().isMock) {
        mockResponse.data = mockResponse.data.map(d =>
          String(d.id) === String(id) ? { ...d, is_active: !currentlyActive } : d
        );
        showStatus(`تم ${currentlyActive ? 'إيقاف' : 'تفعيل'} الجهاز.`, "success");
        return loadDevices();
      }
      const res = await apiRequest(endpoint, "POST", payloadBody);
      showStatus(res.message || "تم تحديث حالة الجهاز.", "success");
      loadDevices();
    } catch (err) {
      showStatus(err.message, "error");
    }
  }

  async function deleteDevice(id) {
    if (!confirm("هل أنت متأكد من حذف هذا الجهاز؟")) return;
    const payloadBody = { id: isNaN(id) ? id : Number(id) };
    try {
      if (getConfig().isMock) {
        mockResponse.data = mockResponse.data.filter(d => String(d.id) !== String(id));
        showStatus("تم حذف الجهاز.", "success");
        return loadDevices();
      }
      const res = await apiRequest(ENDPOINTS.delete, "POST", payloadBody);
      showStatus(res.message || "تم حذف الجهاز بنجاح.", "success");
      loadDevices();
    } catch (err) {
      showStatus(err.message, "error");
    }
  }

  function exportCSV() {
    if (!currentList.length) return showStatus("لا توجد بيانات لتصديرها.", "error");
    const headers = ["id", "name", "deviceId", "serialNumber", "is_default", "is_active"];
    const rows = currentList.map(d => [
      d.id ?? "",
      `"${(d.name ?? "").replace(/"/g, '""')}"`,
      d.deviceId ?? d.device_id ?? "",
      d.serialNumber ?? d.serial ?? "",
      Boolean(d.is_default ?? d.isDefault),
      d.is_active !== false
    ].join(","));

    const csvContent = "\uFEFF" + [headers.join(","), ...rows].join("\n");
    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "devices_list.csv";
    link.click();
  }

  initConfig();
  loadDevices();
</script>
</body>
</html>
"""

# ==========================================
# 2. مسارات الخادم (API Endpoints)
# ==========================================

@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    return HTMLResponse(content=DASHBOARD_HTML)

@app.get("/health")
def health_check():
    return {"is_success": True, "message": "Render Unified Server is running"}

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

@app.post("/api/v1/account/devices/bulk")
def bulk_register_devices(payload: DeviceBulkRegister):
    """
    يستقبل استجابة API كاملة (is_success/message/data) ويدمج كل الأجهزة.
    هذا هو الـ endpoint الذي يرسل إليه سكربت Frida البيانات المعترضة.
    """
    data = payload.data or []
    if not isinstance(data, list):
        return {"is_success": False, "message": "data يجب أن تكون مصفوفة"}

    inserted = 0
    updated = 0
    with get_db() as conn:
        for dev in data:
            if not isinstance(dev, dict):
                continue
            device_id = dev.get("deviceId") or dev.get("device_id")
            if not device_id:
                continue
            exists = conn.execute(
                "SELECT id FROM devices WHERE deviceId = ?", (device_id,)
            ).fetchone()
            upsert_device(conn, dev)
            if exists:
                updated += 1
            else:
                inserted += 1
        conn.commit()

    return {
        "is_success": True,
        "message": f"تم استقبال {len(data)} جهاز (جديد: {inserted}، محدّث: {updated})",
        "data": {"inserted": inserted, "updated": updated, "total": len(data)},
    }

@app.post("/api/v1/account/devices/raw")
async def raw_register_devices(request: Request):
    """
    يستقبل أي JSON خام (استجابة API كما هي) ويحاول استخراج data منه.
    مفيد إذا كان السكربت يرسل الاستجابة كاملة دون تعديل.
    """
    try:
        body = await request.json()
    except Exception as e:
        return {"is_success": False, "message": f"JSON غير صالح: {e}"}

    if isinstance(body, dict):
        data = body.get("data") or body.get("devices") or []
        if not isinstance(data, list):
            data = [data] if data else []
    elif isinstance(body, list):
        data = body
    else:
        return {"is_success": False, "message": "شكل JSON غير مدعوم"}

    inserted = 0
    updated = 0
    with get_db() as conn:
        for dev in data:
            if not isinstance(dev, dict):
                continue
            device_id = dev.get("deviceId") or dev.get("device_id")
            if not device_id:
                continue
            exists = conn.execute(
                "SELECT id FROM devices WHERE deviceId = ?", (device_id,)
            ).fetchone()
            upsert_device(conn, dev)
            if exists:
                updated += 1
            else:
                inserted += 1
        conn.commit()

    return {
        "is_success": True,
        "message": f"تم استقبال {len(data)} جهاز (جديد: {inserted}، محدّث: {updated})",
        "data": {"inserted": inserted, "updated": updated, "total": len(data)},
    }

@app.post("/api/v1/account/device/rename")
def rename_device(body: DeviceAction):
    with get_db() as conn:
        conn.execute("UPDATE devices SET name = ? WHERE id = ?", (body.name, body.id))
        conn.commit()
    return {"is_success": True, "message": "تم تعديل اسم الجهاز"}

@app.post("/api/v1/account/device/activate")
def activate_device(body: DeviceAction):
    with get_db() as conn:
        conn.execute("UPDATE devices SET is_active = 1 WHERE id = ?", (body.id,))
        conn.commit()
    return {"is_success": True, "message": "تم تفعيل الجهاز"}

@app.post("/api/v1/account/device/deactivate")
def deactivate_device(body: DeviceAction):
    with get_db() as conn:
        conn.execute("UPDATE devices SET is_active = 0 WHERE id = ?", (body.id,))
        conn.commit()
    return {"is_success": True, "message": "تم إيقاف الجهاز"}

@app.post("/api/v1/account/device/delete")
def delete_device(body: DeviceAction):
    with get_db() as conn:
        conn.execute("DELETE FROM devices WHERE id = ?", (body.id,))
        conn.commit()
    return {"is_success": True, "message": "تم حذف الجهاز"}

@app.post("/api/v1/account/devices/default/request")
def set_default_device(body: DeviceAction):
    with get_db() as conn:
        conn.execute("UPDATE devices SET is_default = 0")
        conn.execute("UPDATE devices SET is_default = 1 WHERE id = ?", (body.id,))
        conn.commit()
    return {"is_success": True, "message": "تم تعيين الجهاز كافتراضي"}
