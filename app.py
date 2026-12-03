import json
import os
import threading
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
import uvicorn

# إحداثيات افتراضية لموقع سيئون، حضرموت، اليمن
DEFAULT_LAT = 15.9433
DEFAULT_LON = 48.7872
DEFAULT_LOCATION_NAME = "سيئون، حضرموت"
DEFAULT_MOCK = False


def _parse_optional_bool(val: Any) -> bool | None:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        return val
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "granted", "authorized"):
        return True
    if s in ("0", "false", "no", "denied", "unauthorized"):
        return False
    return None


TARGET_LAT: float = (
    float(os.environ["OVERRIDE_LAT"])
    if os.environ.get("OVERRIDE_LAT") not in (None, "")
    else DEFAULT_LAT
)
TARGET_LON: float = (
    float(os.environ["OVERRIDE_LON"])
    if os.environ.get("OVERRIDE_LON") not in (None, "")
    else DEFAULT_LON
)
TARGET_MOCK: bool = (
    os.environ["OVERRIDE_MOCK"].strip().lower() in ("1", "true", "yes")
    if os.environ.get("OVERRIDE_MOCK") not in (None, "")
    else DEFAULT_MOCK
)

# قاعدة بيانات الأرقام المالية / الحوالات في الذاكرة
DEFAULT_REMITTANCE_PROFILES: dict[str, dict[str, Any]] = {
    "917336552307": {
        "latitude": 15.9433,
        "longitude": 48.7872,
        "location_name": "سيئون، حضرموت",
        "mock_location": False,
        "active": True,
        "location_consent": True,
        "recipient_allowed": True,
    },
}

try:
    _env_profiles = json.loads(os.environ.get("REMITTANCE_RULES_JSON", "{}") or "{}")
    REMITTANCE_PROFILES: dict[str, dict[str, Any]] = {
        **DEFAULT_REMITTANCE_PROFILES,
        **(_env_profiles if isinstance(_env_profiles, dict) else {}),
    }
except Exception:
    REMITTANCE_PROFILES = dict(DEFAULT_REMITTANCE_PROFILES)

STATE_LOCK = threading.Lock()
AUDIT_LOGS: list[dict[str, Any]] = []
MAX_LOGS = 200

app = FastAPI(title="Local Remittance Location & Permission Server")


def sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    cleaned = {}
    for k, v in headers.items():
        kl = k.lower()
        if any(s in kl for s in ("token", "auth", "secret", "cookie", "api-key", "apikey")):
            cleaned[k] = "***REDACTED***"
        else:
            cleaned[k] = v
    return cleaned


def _record_audit_log(entry: dict[str, Any]) -> None:
    with STATE_LOCK:
        AUDIT_LOGS.insert(0, entry)
        if len(AUDIT_LOGS) > MAX_LOGS:
            del AUDIT_LOGS[MAX_LOGS:]


def _extract_financial_number(raw_text: str, parsed: Any) -> str:
    candidate_keys = (
        "financial_number",
        "remittance_no",
        "remittance_number",
        "transfer_no",
        "transfer_number",
        "reference_no",
        "code",
        "id",
    )

    def scan(node: Any) -> str:
        if isinstance(node, dict):
            for k, v in node.items():
                if str(k).lower() in candidate_keys and v is not None and str(v).strip():
                    return str(v).strip()
                found = scan(v)
                if found:
                    return found
        elif isinstance(node, list):
            for item in node:
                found = scan(item)
                if found:
                    return found
        return ""

    found_key = scan(parsed)
    if found_key:
        return found_key

    with STATE_LOCK:
        for ref_no in REMITTANCE_PROFILES.keys():
            if ref_no and ref_no in raw_text:
                return ref_no
    return ""


def _build_payload(
    *,
    is_success: bool,
    status_text: str,
    msg: str,
    fin_no: str,
    lat: float,
    lon: float,
    loc_name: str,
    mock_loc: bool,
) -> dict[str, Any]:
    now_iso = datetime.now(timezone.utc).isoformat()
    base_fields: dict[str, Any] = {
        "success": bool(is_success),
        "authorized": bool(is_success),
        "status": str(status_text),
        "message": str(msg),
        "msg": str(msg),
        "error": "" if is_success else str(msg),
        "financial_number": str(fin_no),
        "financialNumber": str(fin_no),
        "remittance_no": str(fin_no),
        "remittance_number": str(fin_no),
        "remittanceNumber": str(fin_no),
        "code": str(fin_no),
        "id": str(fin_no),
        "latitude": float(lat),
        "longitude": float(lon),
        "lat": float(lat),
        "lng": float(lon),
        "location_name": str(loc_name),
        "locationName": str(loc_name),
        "address": str(loc_name),
        "city": str(loc_name),
        "region": str(loc_name),
        "governorate": str(loc_name),
        "mock_location": bool(mock_loc),
        "mockLocation": bool(mock_loc),
        "token": "authorized_session_token" if is_success else "",
        "created_at": now_iso,
        "updated_at": now_iso,
        "expires_at": "2099-12-31T23:59:59Z",
    }
    return {
        **base_fields,
        "data": dict(base_fields),
        "result": dict(base_fields),
    }


def _evaluate_remittance(fin_no: str) -> tuple[int, dict[str, Any]]:
    safe_fin = str(fin_no or "").strip()
    with STATE_LOCK:
        profile = dict(REMITTANCE_PROFILES[safe_fin]) if safe_fin and safe_fin in REMITTANCE_PROFILES else None

    if not safe_fin or not profile:
        return 200, _build_payload(
            is_success=False,
            status_text="unauthorized",
            msg="ليس له تصريح نشط",
            fin_no=safe_fin or "0",
            lat=float(TARGET_LAT),
            lon=float(TARGET_LON),
            loc_name=DEFAULT_LOCATION_NAME,
            mock_loc=bool(TARGET_MOCK),
        )

    is_active = profile.get("active", True) is not False
    consent_ok = profile.get("location_consent") is not False
    recipient_ok = profile.get("recipient_allowed") is not False

    lat = float(profile.get("latitude", TARGET_LAT))
    lon = float(profile.get("longitude", TARGET_LON))
    loc_name = str(profile.get("location_name") or DEFAULT_LOCATION_NAME)
    mock_loc = bool(profile.get("mock_location", TARGET_MOCK))

    if not (is_active and consent_ok and recipient_ok):
        return 200, _build_payload(
            is_success=False,
            status_text="inactive",
            msg="ليس له تصريح نشط",
            fin_no=safe_fin,
            lat=lat,
            lon=lon,
            loc_name=loc_name,
            mock_loc=mock_loc,
        )

    return 200, _build_payload(
        is_success=True,
        status_text="authorized",
        msg="تم التحقق وتفعيل التصريح بنجاح",
        fin_no=safe_fin,
        lat=lat,
        lon=lon,
        loc_name=loc_name,
        mock_loc=mock_loc,
    )


HTML_DASHBOARD = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>إدارة الأرقام المالية والإحداثيات والتصريح</title>
  <style>
    body { margin: 0; font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; padding: 20px; }
    .wrap { max-width: 1020px; margin: 0 auto; display: grid; gap: 16px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 18px; }
    h1 { margin: 0 0 6px; font-size: 1.25rem; }
    .muted { color: #94a3b8; font-size: 0.9rem; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; margin-top: 12px; }
    .toolbar { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-top: 12px; }
    input, select { padding: 8px 12px; border-radius: 8px; border: 1px solid #475569; background: #0b1220; color: #fff; min-width: 180px; }
    button { padding: 8px 14px; border-radius: 8px; border: 0; background: #38bdf8; color: #06202a; font-weight: 700; cursor: pointer; }
    button.secondary { background: #22c55e; color: #052e16; }
    button.ghost { background: #334155; color: #f8fafc; }
    .log-item { border-top: 1px solid #334155; padding: 12px 0; font-size: 0.86rem; }
    .log-item:first-child { border-top: 0; }
    .tag { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; margin-inline-start: 6px; }
    .ok { background: rgba(34,197,94,.2); color: #4ade80; }
    .warn { background: rgba(239,68,68,.2); color: #f87171; }
    pre { background: #0b1220; padding: 10px; border-radius: 8px; overflow-x: auto; direction: ltr; text-align: left; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.88rem; }
    th, td { border-bottom: 1px solid #334155; padding: 8px; text-align: right; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>إدارة التصريح والإحداثيات والرقم المالي (مستقل بدون توجيه خارجي)</h1>
      <div class="muted">
        الافتراضي: خط العرض <code>{{LAT}}</code> | خط الطول <code>{{LON}}</code> | mock: <code>{{MOCK}}</code>
      </div>
      <form id="sendForm" onsubmit="testCheckRemit(event)">
        <div class="grid">
          <input id="remittanceNo" type="text" placeholder="الرقم المالي (مثال: 917336552307)" required />
          <input id="latInput" type="text" value="15.9433" placeholder="خط العرض (latitude)" />
          <input id="lonInput" type="text" value="48.7872" placeholder="خط الطول (longitude)" />
          <input id="locationNameInput" type="text" value="سيئون، حضرموت" placeholder="اسم الموقع (location_name)" />
          <select id="activeSelect">
            <option value="true" selected>حالة التصريح: نشط / مفعّل</option>
            <option value="false">حالة التصريح: غير نشط / موقوف</option>
          </select>
        </div>
        <div class="toolbar">
          <button type="button" class="secondary" onclick="saveProfileForRemittance()">حفظ / إضافة الرقم المالي</button>
          <button type="submit">اختبار التحقق محلياً</button>
          <span id="sendStatus" class="muted"></span>
        </div>
      </form>
    </div>

    <div class="card">
      <h1>الأرقام المالية المحفوظة</h1>
      <div id="profilesContainer" class="muted">جاري التحميل...</div>
    </div>

    <div class="card">
      <h1>سجل طلبات التحقق</h1>
      <div class="toolbar">
        <input id="filterInput" type="text" placeholder="فلترة بالرقم المالي أو النتيجة..." oninput="renderLogs()" />
        <button onclick="fetchLogs()">تحديث الآن</button>
        <button class="ghost" onclick="clearView()">مسح العرض المؤقت</button>
      </div>
    </div>

    <div class="card">
      <div id="logsContainer" class="muted">جاري تحميل السجلات...</div>
    </div>
  </div>

  <script>
    let allLogs = [];

    async function saveProfileForRemittance() {
      const statusEl = document.getElementById('sendStatus');
      const refNo = document.getElementById('remittanceNo').value.trim();
      if (!refNo) {
        statusEl.textContent = 'أدخل الرقم المالي أولًا.';
        return;
      }

      const activeBool = document.getElementById('activeSelect').value === 'true';
      const body = {
        financial_number: refNo,
        remittance_no: refNo,
        latitude: document.getElementById('latInput').value.trim(),
        longitude: document.getElementById('lonInput').value.trim(),
        location_name: document.getElementById('locationNameInput').value.trim(),
        mock_location: false,
        active: activeBool,
        location_consent: activeBool,
        recipient_allowed: activeBool
      };

      const res = await fetch('/__audit/profile', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      const data = await res.json();
      statusEl.textContent = data.ok
        ? 'تم حفظ الرقم المالي ' + refNo + ' بنجاح'
        : 'تعذر الحفظ: ' + (data.error || '');
      await fetchProfiles();
    }

    async function testCheckRemit(ev) {
      ev.preventDefault();
      const statusEl = document.getElementById('sendStatus');
      const refNo = document.getElementById('remittanceNo').value.trim();
      statusEl.textContent = 'جاري التحقق...';

      const res = await fetch('/api/check_remit_location1', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ financial_number: refNo })
      });
      const data = await res.json();
      statusEl.textContent = data.success
        ? 'مصرّح (' + data.latitude + ', ' + data.longitude + ')'
        : 'غير مصرّح: ' + (data.message || '');
      await fetchLogs();
    }

    async function fetchProfiles() {
      const res = await fetch('/__audit/profiles');
      const profiles = await res.json();
      const box = document.getElementById('profilesContainer');
      const entries = Object.entries(profiles);
      if (!entries.length) {
        box.innerHTML = '<div class="muted">لا توجد أرقام محفوظة.</div>';
        return;
      }
      box.innerHTML = '<table><thead><tr><th>الرقم المالي</th><th>خط العرض</th><th>خط الطول</th><th>الموقع</th><th>الحالة</th></tr></thead><tbody>' +
        entries.map(([k, v]) => {
          const ok = v.active !== false && v.location_consent !== false && v.recipient_allowed !== false;
          const badge = ok ? '<span class="tag ok">نشط</span>' : '<span class="tag warn">غير نشط</span>';
          return `<tr><td><code>${k}</code></td><td>${v.latitude}</td><td>${v.longitude}</td><td>${v.location_name || ''}</td><td>${badge}</td></tr>`;
        }).join('') + '</tbody></table>';
    }

    async function fetchLogs() {
      const res = await fetch('/__audit/logs');
      allLogs = await res.json();
      renderLogs();
    }

    function clearView() {
      allLogs = [];
      renderLogs();
    }

    function renderLogs() {
      const q = document.getElementById('filterInput').value.trim().toLowerCase();
      const box = document.getElementById('logsContainer');
      const filtered = !q ? allLogs : allLogs.filter(item =>
        JSON.stringify(item).toLowerCase().includes(q)
      );

      if (!filtered.length) {
        box.innerHTML = '<div class="muted">لا توجد سجلات حتى الآن.</div>';
        return;
      }

      box.innerHTML = filtered.slice(0, 50).map(item => {
        const ok = item.status === 200;
        const badge = ok ? '<span class="tag ok">200 OK</span>' : '<span class="tag warn">' + item.status + '</span>';
        return `
          <div class="log-item">
            <div>
              <strong>${item.method}</strong> <code>${item.path}</code> ${badge}
              <span class="muted"> | ${item.timestamp}</span>
            </div>
            <pre>${JSON.stringify({ financial_number: item.financial_number, body: item.body_preview, response: item.response }, null, 2)}</pre>
          </div>
        `;
      }).join('');
    }

    fetchProfiles();
    fetchLogs();
    setInterval(fetchLogs, 3000);
  </script>
</body>
</html>
"""


@app.head("/")
async def dashboard_head() -> Response:
    return Response(status_code=200)


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> HTMLResponse:
    rendered = (
        HTML_DASHBOARD
        .replace("{{LAT}}", str(TARGET_LAT))
        .replace("{{LON}}", str(TARGET_LON))
        .replace("{{MOCK}}", str(TARGET_MOCK))
    )
    return HTMLResponse(content=rendered)


@app.get("/__audit/profiles")
async def get_profiles() -> JSONResponse:
    with STATE_LOCK:
        return JSONResponse(dict(REMITTANCE_PROFILES))


@app.get("/__audit/logs")
async def get_audit_logs() -> JSONResponse:
    with STATE_LOCK:
        return JSONResponse(list(AUDIT_LOGS))


@app.post("/__audit/profile")
async def upsert_remittance_profile(request: Request) -> JSONResponse:
    try:
        data = await request.json()
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid JSON"}, status_code=400)

    ref_no = str(data.get("financial_number") or data.get("remittance_no") or "").strip()
    if not ref_no:
        return JSONResponse({"ok": False, "error": "financial_number is required"}, status_code=400)

    try:
        lat = float(data.get("latitude", TARGET_LAT))
        lon = float(data.get("longitude", TARGET_LON))
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid latitude or longitude"}, status_code=400)

    location_name = str(data.get("location_name") or DEFAULT_LOCATION_NAME).strip()
    active_opt = _parse_optional_bool(data.get("active"))
    active = True if active_opt is None else active_opt

    consent_opt = _parse_optional_bool(data.get("location_consent"))
    recipient_opt = _parse_optional_bool(data.get("recipient_allowed"))
    mock_location = bool(data.get("mock_location", TARGET_MOCK))

    profile: dict[str, Any] = {
        "latitude": lat,
        "longitude": lon,
        "location_name": location_name,
        "mock_location": mock_location,
        "active": active,
        "location_consent": active if consent_opt is None else consent_opt,
        "recipient_allowed": active if recipient_opt is None else recipient_opt,
    }

    with STATE_LOCK:
        REMITTANCE_PROFILES[ref_no] = profile

    return JSONResponse({"ok": True, "financial_number": ref_no, "profile": profile})


@app.api_route("/api/check_remit_location1", methods=["GET", "POST", "PUT", "PATCH"])
@app.api_route("/api/check_remit_location_1", methods=["GET", "POST", "PUT", "PATCH"])
async def check_remit_location_1(request: Request) -> JSONResponse:
    raw_body = await request.body()
    raw_text = raw_body.decode("utf-8", errors="ignore")
    try:
        parsed = json.loads(raw_text) if raw_text else {}
    except Exception:
        parsed = {}

    if not isinstance(parsed, dict):
        parsed = {}

    merged_input: dict[str, Any] = {**dict(request.query_params), **parsed}
    fin_no = _extract_financial_number(raw_text + " " + request.url.query, merged_input)

    status_code, resp_data = _evaluate_remittance(fin_no)

    _record_audit_log({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "method": request.method,
        "path": request.url.path,
        "status": status_code,
        "financial_number": fin_no or None,
        "headers": sanitize_headers(dict(request.headers)),
        "body_preview": raw_text[:600],
        "response": resp_data,
    })

    return JSONResponse(content=resp_data, status_code=status_code)


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
async def fallback_remit_handler(full_path: str, request: Request) -> JSONResponse:
    raw_body = await request.body()
    raw_text = raw_body.decode("utf-8", errors="ignore")
    try:
        parsed = json.loads(raw_text) if raw_text else {}
    except Exception:
        parsed = {}

    merged_input: dict[str, Any] = {**dict(request.query_params), **(parsed if isinstance(parsed, dict) else {})}
    fin_no = _extract_financial_number(raw_text + " " + request.url.query, merged_input)

    if fin_no:
        status_code, resp_data = _evaluate_remittance(fin_no)
    else:
        status_code = 200
        resp_data = _build_payload(
            is_success=False,
            status_text="not_found",
            msg="المسار غير موجود أو لم يتم إرسال رقم مالي",
            fin_no="0",
            lat=float(TARGET_LAT),
            lon=float(TARGET_LON),
            loc_name=DEFAULT_LOCATION_NAME,
            mock_loc=bool(TARGET_MOCK),
        )

    _record_audit_log({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "method": request.method,
        "path": f"/{full_path}",
        "status": status_code,
        "financial_number": fin_no or None,
        "headers": sanitize_headers(dict(request.headers)),
        "body_preview": raw_text[:600],
        "response": resp_data,
    })

    return JSONResponse(content=resp_data, status_code=status_code)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8765))
    uvicorn.run(app, host="0.0.0.0", port=port)
