// 完美境界牙醫診所排班打卡系統後端 Worker（hr-database）
// 強制掃 QR 版：/api/state 行為與原版完全一致，另新增 QR 簽發與驗證端點。
// 部署前必須先在 Cloudflare 設定密鑰 QR_SECRET（至少 32 字元），未設定時 QR 端點回 503（fail closed）。

const QR_WINDOW_SEC = 30;
const QR_TOKEN_RE = /^PBQR1\.(\d{1,12})\.([0-9a-f]{32})$/;

function normalizeHalfWidthStr(val) {
  return String(val || '')
    .trim()
    .replace(/[\uff01-\uff5e]/g, ch => String.fromCharCode(ch.charCodeAt(0) - 0xfee0))
    .replace(/\u3000/g, ' ');
}

function normalizeEmpNo(val) {
  return normalizeHalfWidthStr(val).toUpperCase();
}

// 長度不同也走完整迴圈，避免以回應時間猜測簽章
function timingSafeEqualStr(a, b) {
  const sa = String(a || '');
  const sb = String(b || '');
  let diff = sa.length ^ sb.length;
  const len = Math.max(sa.length, sb.length);
  for (let i = 0; i < len; i++) {
    diff |= (sa.charCodeAt(i) || 0) ^ (sb.charCodeAt(i) || 0);
  }
  return diff === 0;
}

async function hmacSha256Hex(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function qrTokenSignature(secret, windowIndex) {
  const hex = await hmacSha256Hex(secret, `pb-qr-v1:${windowIndex}`);
  return hex.slice(0, 32);
}

// QR 端點只讀取人員資料驗證身分，不寫入資料庫
async function loadStateUsers(env) {
  try {
    const row = await env.DB.prepare('SELECT payload FROM app_state_sync WHERE id = ?').bind('main').first();
    if (!row || !row.payload) return [];
    const state = JSON.parse(row.payload);
    return state && Array.isArray(state.users) ? state.users : [];
  } catch (e) {
    return [];
  }
}

function findUserByEmpNo(users, empNo) {
  const target = normalizeEmpNo(empNo);
  if (!target) return null;
  return users.find(u => u && normalizeEmpNo(u.empNo) === target) || null;
}

// 密碼空值時比照前端預設：專用機 qr888、其他 1234；比對方式與前端登入一致（全形轉半形）
function checkUserPassword(user, providedPassword) {
  if (!user || typeof providedPassword !== 'string') return false;
  const expected = normalizeHalfWidthStr(user.password || (user.role === 'kiosk' ? 'qr888' : '1234'));
  const provided = normalizeHalfWidthStr(providedPassword);
  return timingSafeEqualStr(provided, expected);
}

async function handleQrRequest(request, env, url, corsHeaders) {
  const secret = typeof env.QR_SECRET === 'string' ? env.QR_SECRET : '';
  if (secret.length < 32) {
    return Response.json({ ok: false, error: 'qr not configured' }, { status: 503, headers: corsHeaders });
  }
  if (request.method !== 'POST') {
    return Response.json({ ok: false, error: 'method not allowed' }, { status: 405, headers: corsHeaders });
  }

  let body;
  try {
    body = await request.json();
  } catch (e) {
    return Response.json({ ok: false, error: 'invalid request' }, { status: 400, headers: corsHeaders });
  }
  const empNo = body && typeof body.empNo === 'string' ? body.empNo : '';
  const password = body && typeof body.password === 'string' ? body.password : null;
  if (!normalizeEmpNo(empNo) || password === null) {
    return Response.json({ ok: false, error: 'invalid request' }, { status: 400, headers: corsHeaders });
  }

  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const currentWindow = Math.floor(nowSec / QR_WINDOW_SEC);
  const users = await loadStateUsers(env);
  const user = findUserByEmpNo(users, empNo);
  const passwordOk = Boolean(user && user.active !== false && checkUserPassword(user, password));

  // 簽發：僅專用機或管理者，一般助理不得取得金鑰（避免在家自行產生條碼）
  if (url.pathname === '/api/qr-token') {
    if (!passwordOk || (user.role !== 'kiosk' && user.role !== 'admin')) {
      return Response.json({ ok: false, error: 'verification failed' }, { status: 401, headers: corsHeaders });
    }
    const sig = await qrTokenSignature(secret, currentWindow);
    return Response.json({
      ok: true,
      token: `PBQR1.${currentWindow}.${sig}`,
      window: currentWindow,
      expiresInSec: (currentWindow + 1) * QR_WINDOW_SEC - nowSec,
      serverTime: new Date(nowMs).toISOString()
    }, { headers: corsHeaders });
  }

  // 驗證：掃碼打卡時由手機送出，專用機本人不可打卡
  if (url.pathname === '/api/qr-verify') {
    const token = body && typeof body.token === 'string' ? body.token.trim() : '';
    const match = token.match(QR_TOKEN_RE);
    if (!match) {
      return Response.json({ ok: false, error: 'invalid request' }, { status: 400, headers: corsHeaders });
    }
    const tokenWindow = Number(match[1]);
    const windowDiff = currentWindow - tokenWindow;
    let tokenOk = false;
    if (windowDiff === 0 || windowDiff === 1) {
      const expectedSig = await qrTokenSignature(secret, tokenWindow);
      tokenOk = timingSafeEqualStr(match[2], expectedSig);
    }
    if (!tokenOk || !passwordOk || user.role === 'kiosk') {
      return Response.json({ ok: false, error: 'verification failed' }, { status: 401, headers: corsHeaders });
    }
    const issuedAtSec = nowSec;
    const nonceBytes = crypto.getRandomValues(new Uint8Array(8));
    const nonce = Array.from(nonceBytes).map(b => b.toString(16).padStart(2, '0')).join('');
    const receiptSig = (await hmacSha256Hex(
      secret,
      `pb-qr-receipt-v1:${normalizeEmpNo(user.empNo)}:${tokenWindow}:${issuedAtSec}:${nonce}`
    )).slice(0, 32);
    return Response.json({
      ok: true,
      window: tokenWindow,
      verifiedAt: new Date(nowMs).toISOString(),
      receipt: `PBR1.${issuedAtSec}.${nonce}.${receiptSig}`
    }, { headers: corsHeaders });
  }

  return Response.json({ ok: false, error: 'not found' }, { status: 404, headers: corsHeaders });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type'
    };
    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    if (url.pathname === '/api/qr-token' || url.pathname === '/api/qr-verify') {
      return handleQrRequest(request, env, url, corsHeaders);
    }

    await env.DB.prepare(
      'CREATE TABLE IF NOT EXISTS app_state_sync (id TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP, version INTEGER NOT NULL DEFAULT 0)'
    ).run();

    if (url.pathname === '/api/state' && request.method === 'GET') {
      const row = await env.DB.prepare('SELECT payload, version FROM app_state_sync WHERE id = ?').bind('main').first();
      return Response.json({
        ok: true,
        state: row ? JSON.parse(row.payload) : null,
        version: row ? Number(row.version || 0) : 0
      }, { headers: corsHeaders });
    }

    if (url.pathname === '/api/state' && request.method === 'POST') {
      let body;
      try {
        body = await request.json();
      } catch (e) {
        return Response.json({ ok: false, error: 'invalid json' }, { status: 400, headers: corsHeaders });
      }
      const state = body && body.state;
      // 防呆：沒有人員資料的內容不允許寫入，避免把資料庫清空
      if (!state || typeof state !== 'object' || !Array.isArray(state.users) || state.users.length === 0) {
        return Response.json({ ok: false, error: 'invalid state' }, { status: 400, headers: corsHeaders });
      }
      const payload = JSON.stringify(state);
      const baseVersion = Number.isInteger(body.baseVersion) ? body.baseVersion : null;

      // 舊版前端沒有帶版本號：維持原本行為（直接寫入），但仍把版本號 +1
      if (baseVersion === null) {
        await env.DB.prepare(
          "INSERT INTO app_state_sync (id, payload, updated_at, version) VALUES ('main', ?, datetime('now', '+8 hours'), 1) " +
          'ON CONFLICT(id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at, version = app_state_sync.version + 1'
        ).bind(payload).run();
        const row = await env.DB.prepare('SELECT version FROM app_state_sync WHERE id = ?').bind('main').first();
        return Response.json({ ok: true, version: row ? Number(row.version || 0) : 1 }, { headers: corsHeaders });
      }

      // 新版前端：版本號相同才允許寫入（比對與寫入在同一句 SQL 內完成）
      const upd = await env.DB.prepare(
        "UPDATE app_state_sync SET payload = ?, updated_at = datetime('now', '+8 hours'), version = version + 1 WHERE id = 'main' AND version = ?"
      ).bind(payload, baseVersion).run();
      if (upd.meta && upd.meta.changes === 1) {
        return Response.json({ ok: true, version: baseVersion + 1 }, { headers: corsHeaders });
      }

      let cur = await env.DB.prepare('SELECT payload, version FROM app_state_sync WHERE id = ?').bind('main').first();
      if (!cur) {
        // 資料庫還沒有這一筆：第一次寫入
        const ins = await env.DB.prepare(
          "INSERT OR IGNORE INTO app_state_sync (id, payload, updated_at, version) VALUES ('main', ?, datetime('now', '+8 hours'), 1)"
        ).bind(payload).run();
        if (ins.meta && ins.meta.changes === 1) {
          return Response.json({ ok: true, version: 1 }, { headers: corsHeaders });
        }
        cur = await env.DB.prepare('SELECT payload, version FROM app_state_sync WHERE id = ?').bind('main').first();
      }
      // 版本不符：有人已先存檔，不寫入，回傳最新資料與版本
      return Response.json({
        ok: false,
        conflict: true,
        version: Number(cur.version || 0),
        state: JSON.parse(cur.payload)
      }, { status: 409, headers: corsHeaders });
    }

    return new Response('Clinic API Running', { status: 200, headers: corsHeaders });
  }
};
