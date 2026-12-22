DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>لوحة إدارة الأجهزة المرتبطة</title>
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
    .container { max-width: 1100px; margin: 0 auto; }
    header {
      display: flex; justify-content: space-between; align-items: center;
      flex-wrap: wrap; gap: 12px; margin-bottom: 24px;
      padding-bottom: 16px; border-bottom: 1px solid var(--border);
    }
    h1 { margin: 0; font-size: 1.4rem; }
    .badge {
      padding: 4px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 600;
      display: inline-block;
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
      padding: 8px 13px; border: none; border-radius: 8px; cursor: pointer;
      font-weight: 600; font-size: 0.85rem; transition: 0.2s;
    }
    .btn-primary { background: var(--primary); color: white; }
    .btn-primary:hover { background: var(--primary-hover); }
    .btn-success { background: var(--success); color: #052e16; }
    .btn-warning { background: var(--warning); color: #451a03; }
    .btn-danger { background: var(--danger); color: white; }
    .btn-outline { background: transparent; border: 1px solid var(--border); color: var(--text); }
    .btn-sm { padding: 5px 9px; font-size: 0.78rem; }
    .alert {
      padding: 12px 16px; border-radius: 8px; margin-bottom: 16px; display: none;
      font-size: 0.9rem;
    }
    .alert-info { background: rgba(59, 130, 246, 0.15); border: 1px solid #3b82f6; color: #93c5fd; }
    .alert-err { background: rgba(239, 68, 68, 0.15); border: 1px solid #ef4444; color: #fca5a5; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; }
    th, td {
      padding: 12px 10px; text-align: right; border-bottom: 1px solid var(--border);
      font-size: 0.88rem; vertical-align: middle;
    }
    th { color: var(--muted); font-weight: 600; }
    .actions { display: flex; flex-wrap: wrap; gap: 6px; }
    .uuid-box {
      display: inline-flex; align-items: center; gap: 6px;
      background: #0f172a; border: 1px solid var(--border);
      padding: 4px 8px; border-radius: 6px; direction: ltr;
    }
    .uuid-box code {
      color: #38bdf8; font-size: 0.8rem; word-break: break-all; user-select: all;
    }
    .hidden { display: none; }
  </style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>🛡️ لوحة التحكم في الأجهزة المرتبطة</h1>
      <small style="color: var(--muted);">المعرّف الفريد لهذا المتصفح (UUID): <code id="currentUuidDisplay" style="color:#38bdf8;">...</code></small>
    </div>
    <div style="display:flex; gap:8px;">
      <span id="devicesCountBadge" class="badge badge-blue">الأجهزة: 0</span>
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
        أدخل رمز التحقق لتفعيل هذا الجهاز وعرض جميع الأجهزة المرتبطة بحسابك:
      </p>
      <label>رمز التحقق (6 أرقام)</label>
      <input type="text" id="otpInput" placeholder="123456" />
      <button class="btn-success" onclick="verifyOtp()">تفعيل الجهاز</button>
    </div>
  </div>

  <!-- قسم عرض الأجهزة المرتبطة ومعرفاتها الفريدة -->
  <div id="devicesSection" class="card hidden">
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
      <h3 style="margin:0;">📱 أسماء الأجهزة المرتبطة ومعرّفاتها الفريدة (UUID)</h3>
      <button class="btn-primary btn-sm" onclick="loadDevices()">🔄 تحديث القائمة</button>
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>اسم الجهاز</th>
            <th>المعرّف الفريد (x-device-uuid)</th>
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

  function copyUuid(uuidText) {
    navigator.clipboard.writeText(uuidText);
    showAlert('تم نسخ المعرّف الفريد للجهاز: ' + uuidText);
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
      document.getElementById('devicesCountBadge').textContent = `الأجهزة: ${data.devices.length}`;
      const tbody = document.getElementById('devicesTableBody');
      tbody.innerHTML = '';

      data.devices.forEach((dev, index) => {
        const statusBadge = dev.is_active
          ? '<span class="badge badge-green">مفعّل</span>'
          : '<span class="badge badge-red">موقوف</span>';
        const roleBadge = dev.is_default
          ? '<span class="badge badge-blue">افتراضي (رئيسي)</span>'
          : '<span class="badge badge-yellow">فرعي</span>';
        const currentTag = dev.is_current ? ' <span class="badge badge-green">هذا الجهاز</span>' : '';

        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td>${index + 1}</td>
          <td>
            <strong style="font-size:0.95rem;">${dev.device_name}</strong>${currentTag}<br>
            <small style="color:var(--muted)">${dev.device_brand || 'جهاز'} • ${dev.device_os || ''}</small>
          </td>
          <td>
            <div class="uuid-box">
              <code>${dev.device_uuid}</code>
              <button class="btn-outline btn-sm" onclick="copyUuid('${dev.device_uuid}')">نسخ</button>
            </div>
          </td>
          <td>${statusBadge}</td>
          <td>${roleBadge}</td>
          <td class="actions">
            ${!dev.is_active ? `<button class="btn-success btn-sm" onclick="deviceCmd('/api/v1/account/device/activate?device_id=${dev.id}')">تفعيل</button>` : ''}
            ${dev.is_active && !dev.is_current ? `<button class="btn-warning btn-sm" onclick="deviceCmd('/api/v1/account/device/deactivate?device_id=${dev.id}')">إيقاف</button>` : ''}
            ${dev.is_active && !dev.is_default ? `<button class="btn-primary btn-sm" onclick="setDefault(${dev.id})">افتراضي</button>` : ''}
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

  window.onload = () => {
    const savedPhone = localStorage.getItem('last-phone');
    if (savedPhone) document.getElementById('phoneInput').value = savedPhone;
    loadDevices();
  };
</script>
</body>
</html>
"""
