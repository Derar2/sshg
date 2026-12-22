DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>إدارة الأجهزة</title>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, 'Segoe UI', Tahoma, sans-serif; }
    body {
      margin: 0;
      background-color: #F3F4F6;
      color: #1F2937;
    }
    /* الشريط العلوي المطابق للصورة */
    .topbar {
      background-color: #E5E7EB;
      padding: 14px 20px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      position: sticky;
      top: 0;
      z-index: 10;
    }
    .topbar h1 {
      margin: 0;
      font-size: 18px;
      font-weight: 700;
      color: #374151;
    }
    .topbar-actions {
      display: flex;
      gap: 8px;
      align-items: center;
    }
    .container {
      max-width: 620px;
      margin: 18px auto;
      padding: 0 14px;
    }
    /* بطاقات تسجيل الدخول والـ OTP */
    .auth-card {
      background: #FFFFFF;
      border-radius: 18px;
      padding: 18px;
      margin-bottom: 14px;
      box-shadow: 0 3px 8px rgba(0,0,0,0.06);
    }
    .auth-card h3 {
      margin: 0 0 12px 0;
      font-size: 15px;
      color: #374151;
    }
    input {
      width: 100%;
      padding: 10px 12px;
      border: 1px solid #D1D5DB;
      border-radius: 10px;
      margin-bottom: 10px;
      font-size: 14px;
      background: #F9FAFB;
    }
    .btn {
      border: none;
      border-radius: 8px;
      padding: 8px 14px;
      font-size: 13px;
      font-weight: 700;
      cursor: pointer;
    }
    .btn-teal { background: #00897B; color: #FFFFFF; }
    .btn-gray { background: #6B7280; color: #FFFFFF; }
    .btn-light { background: #E5E7EB; color: #374151; }

    /* تصميم بطاقة الجهاز المطابق للصورة 100% */
    .device-card {
      background-color: #FFFFFF;
      border-radius: 18px;
      padding: 14px 16px;
      margin-bottom: 14px;
      box-shadow: 0 3px 8px rgba(0, 0, 0, 0.06);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .device-right {
      display: flex;
      align-items: center;
      gap: 12px;
      min-width: 0;
      flex: 1;
    }
    .phone-circle {
      width: 46px;
      height: 46px;
      min-width: 46px;
      border-radius: 50%;
      background-color: #00897B;
      display: flex;
      align-items: center;
      justify-content: center;
      color: #FFFFFF;
    }
    .device-info {
      min-width: 0;
      flex: 1;
    }
    .device-name {
      font-size: 16px;
      font-weight: 700;
      color: #1F2937;
      margin-bottom: 3px;
    }
    .device-uuid {
      font-size: 11.5px;
      font-family: monospace;
      color: #6B7280;
      direction: ltr;
      text-align: right;
      word-break: break-all;
      cursor: pointer;
    }
    .device-uuid:hover {
      color: #00897B;
      text-decoration: underline;
    }

    /* الشارة الخضراء وأزرار التحكم على اليسار */
    .badge-main {
      background-color: #8BC34A;
      color: #FFFFFF;
      font-size: 12px;
      font-weight: 700;
      padding: 6px 12px;
      border-radius: 6px;
      white-space: nowrap;
    }
    .device-controls {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .btn-status {
      color: #FFFFFF;
      border: none;
      border-radius: 6px;
      padding: 5px 12px;
      font-size: 12px;
      font-weight: 700;
      cursor: pointer;
      white-space: nowrap;
    }
    .status-disable { background-color: #6B7280; }
    .status-enable { background-color: #00897B; }
    .icon-btn {
      background: none;
      border: none;
      padding: 4px;
      cursor: pointer;
      color: #6B7280;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .icon-btn:hover { color: #1F2937; }

    .alert {
      background: #FEF3C7;
      color: #92400E;
      padding: 10px 14px;
      border-radius: 10px;
      font-size: 13px;
      margin-bottom: 14px;
      display: none;
      text-align: center;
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

    <!-- قسم تسجيل الدخول / تفعيل الجلسة -->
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

    <!-- قائمة الأجهزة المرتبطة (الاسم + المعرّف الفريد فقط) -->
    <div id="devicesList"></div>
  </div>

<script>
  let deviceUuid = localStorage.getItem('x-device-uuid');
  if (!deviceUuid) {
    deviceUuid = crypto.randomUUID();
    localStorage.setItem('x-device-uuid', deviceUuid);
  }

  function showMsg(text) {
    const box = document.getElementById('alertBox');
    box.textContent = text;
    box.style.display = 'block';
    setTimeout(() => { box.style.display = 'none'; }, 4000);
  }

  function copyUuid(uuid) {
    navigator.clipboard.writeText(uuid);
    showMsg('تم نسخ المعرّف: ' + uuid);
  }

  function getHeaders() {
    const h = {
      'Content-Type': 'application/json',
      'x-device-uuid': deviceUuid
    };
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

    const res = await fetch('/api/v1/account/devices', { headers: getHeaders() });
    if (!res.ok) return;
    const data = await res.json();

    document.getElementById('authSection').classList.add('hidden');
    document.getElementById('logoutBtn').classList.remove('hidden');

    const list = document.getElementById('devicesList');
    list.innerHTML = '';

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
            <button class="icon-btn" title="تعديل الاسم" onclick="renameDev(${dev.id}, '${dev.device_name}')">
              <svg width="19" height="19" viewBox="0 0 24 24" fill="currentColor">
                <path d="M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zM20.71 7.04a1.003 1.003 0 0 0 0-1.42l-2.34-2.34a1.003 1.003 0 0 0-1.42 0l-1.83 1.83 3.75 3.75 1.84-1.82z"/>
              </svg>
            </button>
          </div>`;

      card.innerHTML = `
        <div class="device-right">
          <div class="phone-circle">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <rect x="6" y="2" width="12" height="20" rx="2" ry="2"></rect>
              <line x1="12" y1="18" x2="12.01" y2="18"></line>
            </svg>
          </div>
          <div class="device-info">
            <div class="device-name">${dev.device_name}</div>
            <div class="device-uuid" title="اضغط للنسخ" onclick="copyUuid('${dev.device_uuid}')">${dev.device_uuid}</div>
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
    else showMsg('فشل تغيير الحالة');
  }

  async function renameDev(id, oldName) {
    const newName = prompt('أدخل اسم الجهاز الجديد:', oldName);
    if (!newName || newName.trim() === oldName) return;
    const res = await fetch('/api/v1/account/device/rename', {
      method: 'POST',
      headers: getHeaders(),
      body: JSON.stringify({ device_id: id, device_name: newName.trim() })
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
  }

  function logout() {
    localStorage.removeItem('x-device-token');
    document.getElementById('devicesList').innerHTML = '';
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
