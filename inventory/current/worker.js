/**
 * 完美境界牙醫診所材料庫存系統 — Cloudflare Worker 後端（P0 止血版）
 * 綁定變數：DB (D1 Database)、SESSION_SECRET (Secret，至少 32 字元)
 *
 * P0 修復重點：
 * - /api/bootstrap、/api/sync 必須先登入（HttpOnly session cookie），後端依角色授權
 * - 密碼以 PBKDF2 加鹽雜湊儲存，API 永不回傳密碼；舊明文密碼登入成功後自動升級雜湊
 * - allowedPages 寫入資料庫保存，不再同步後消失
 * - 同步帶版本號，版本衝突回 409，避免多人整包覆寫
 * - D1 降讀取版：新增 GET /api/version 輕量版本查詢（登入檢查 + 版本號共 2 列），
 *   背景同步先查版本、沒變就不全量讀取；ensureSchema 每個 isolate 只跑一次
 * - 登入失敗次數限制；錯誤訊息不外洩內部細節
 */

import INDEX_HTML from './page.html';

const SESSION_COOKIE = 'inventory_session';
const SESSION_TTL_SECONDS = 12 * 60 * 60;
const PBKDF2_ITERATIONS = 100000;
const VALID_ROLES = ['ADMIN', 'LEAD_ASSISTANT', 'STAFF'];
const VALID_PAGES = ['overview', 'query', 'stock-inbound', 'stock-in', 'stock-out', 'stock-out-query', 'movements', 'items-master', 'import', 'locations', 'users'];
const DEFAULT_PAGES = {
  ADMIN: VALID_PAGES,
  LEAD_ASSISTANT: ['overview', 'query', 'stock-inbound', 'stock-in', 'stock-out', 'stock-out-query', 'movements', 'items-master', 'import', 'locations'],
  STAFF: ['overview', 'query', 'stock-inbound', 'stock-out', 'stock-out-query', 'movements']
};

function json(data, status = 200, extraHeaders = {}) {
  return Response.json(data, {
    status,
    headers: { 'Cache-Control': 'no-store', ...extraHeaders }
  });
}

function safeParse(text, fallback) {
  try {
    const v = JSON.parse(text || '');
    return v === null || v === undefined ? fallback : v;
  } catch (_) {
    return fallback;
  }
}

function b64urlEncode(bytes) {
  let bin = '';
  for (const b of new Uint8Array(bytes)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(str) {
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  const bin = atob(str.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function timingSafeEqual(a, b) {
  const ba = new TextEncoder().encode(String(a));
  const bb = new TextEncoder().encode(String(b));
  if (ba.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITERATIONS }, key, 256
  );
  return `pbkdf2$${PBKDF2_ITERATIONS}$${b64urlEncode(salt)}$${b64urlEncode(bits)}`;
}

async function verifyPassword(password, stored) {
  if (!stored) return false;
  if (!String(stored).startsWith('pbkdf2$')) {
    // 舊版明文密碼：僅供登入時比對，成功後由呼叫端升級為雜湊
    return timingSafeEqual(password, stored);
  }
  const parts = String(stored).split('$');
  if (parts.length !== 4) return false;
  const iterations = parseInt(parts[1], 10);
  if (!iterations || iterations < 10000 || iterations > 1000000) return false;
  const salt = b64urlDecode(parts[2]);
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256
  );
  return timingSafeEqual(b64urlEncode(bits), parts[3]);
}

async function signSession(env, userId, sessionVersion = 0) {
  const payload = b64urlEncode(new TextEncoder().encode(JSON.stringify({
    sub: userId,
    sv: sessionVersion,
    exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS
  })));
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(env.SESSION_SECRET),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return `${payload}.${b64urlEncode(sig)}`;
}

function sessionCookie(value, maxAge) {
  return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

async function getSessionUser(request, env) {
  const cookieHeader = request.headers.get('Cookie') || '';
  const match = cookieHeader.match(new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`));
  if (!match) return null;
  const [payload, sig] = match[1].split('.');
  if (!payload || !sig) return null;
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(env.SESSION_SECRET),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']
  );
  const ok = await crypto.subtle.verify('HMAC', key, b64urlDecode(sig), new TextEncoder().encode(payload));
  if (!ok) return null;
  const data = safeParse(new TextDecoder().decode(b64urlDecode(payload)), null);
  if (!data || !data.sub || data.exp < Math.floor(Date.now() / 1000)) return null;
  const u = await env.DB.prepare(
    'SELECT id, name, email, zone, role_title, role_level, is_admin, allowed_pages_json, session_version, is_active FROM inventory_users WHERE id = ?1'
  ).bind(data.sub).first();
  if (!u || u.is_active !== 1) return null;
  if ((data.sv || 0) !== (u.session_version || 0)) return null;
  return toPublicUser(u);
}

function resolveRole(u) {
  return VALID_ROLES.includes(u.role_level) ? u.role_level : (u.is_admin === 1 ? 'ADMIN' : 'STAFF');
}

function toPublicUser(u) {
  const roleLevel = resolveRole(u);
  const storedPages = safeParse(u.allowed_pages_json, null);
  return {
    id: u.id,
    name: u.name,
    email: u.email,
    zone: u.zone || '',
    roleTitle: u.role_title || '',
    roleLevel,
    isAdmin: roleLevel === 'ADMIN',
    allowedPages: Array.isArray(storedPages)
      ? storedPages.filter(p => VALID_PAGES.includes(p))
      : DEFAULT_PAGES[roleLevel],
    passwordHash: '',
    active: u.is_active === 1,
    avatar: (u.name || '員').slice(0, 1)
  };
}

async function ensureSchema(env) {
  const statements = [
    `CREATE TABLE IF NOT EXISTS inventory_users (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, zone TEXT NOT NULL DEFAULT '',
      role_title TEXT NOT NULL DEFAULT '', role_level TEXT NOT NULL DEFAULT 'STAFF',
      is_admin INTEGER NOT NULL DEFAULT 0, password_hash TEXT NOT NULL DEFAULT '',
      allowed_pages_json TEXT, is_active INTEGER NOT NULL DEFAULT 1)`,
    `CREATE TABLE IF NOT EXISTS inventory_locations (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, floor TEXT NOT NULL DEFAULT '',
      note TEXT NOT NULL DEFAULT '', is_active INTEGER NOT NULL DEFAULT 1)`,
    `CREATE TABLE IF NOT EXISTS inventory_items (
      id TEXT PRIMARY KEY, item_code TEXT, name TEXT NOT NULL, category TEXT NOT NULL DEFAULT '',
      tags_json TEXT NOT NULL DEFAULT '[]', base_unit TEXT NOT NULL DEFAULT '',
      vendor TEXT NOT NULL DEFAULT '', unit_price REAL, is_active INTEGER NOT NULL DEFAULT 1)`,
    `CREATE TABLE IF NOT EXISTS inventory_balances (
      id TEXT PRIMARY KEY, item_id TEXT NOT NULL, location_id TEXT NOT NULL,
      qty REAL, min_threshold REAL, updated_at TEXT,
      UNIQUE(item_id, location_id))`,
    `CREATE TABLE IF NOT EXISTS inventory_movements (
      id TEXT PRIMARY KEY, type TEXT NOT NULL, item_id TEXT NOT NULL, location_id TEXT NOT NULL,
      delta_qty REAL, after_qty REAL, unit TEXT, operator_sub TEXT NOT NULL DEFAULT '',
      operator_name TEXT NOT NULL DEFAULT '', operator_email TEXT NOT NULL DEFAULT '',
      source_key TEXT, note TEXT NOT NULL DEFAULT '', reverses_id TEXT, created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS inventory_notifications (
      id TEXT PRIMARY KEY, type TEXT NOT NULL DEFAULT 'STOCK_OUT_ALERT',
      operator_id TEXT NOT NULL DEFAULT '', operator_name TEXT NOT NULL DEFAULT '',
      operator_email TEXT NOT NULL DEFAULT '', items_json TEXT NOT NULL DEFAULT '[]',
      note TEXT NOT NULL DEFAULT '', has_low_stock INTEGER NOT NULL DEFAULT 0,
      recipient_ids_json TEXT NOT NULL DEFAULT '[]', recipient_names_json TEXT NOT NULL DEFAULT '[]',
      read_by_ids_json TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE TABLE IF NOT EXISTS inventory_sync_meta (id INTEGER PRIMARY KEY, version INTEGER NOT NULL DEFAULT 0)`,
    `INSERT OR IGNORE INTO inventory_sync_meta (id, version) VALUES (1, 0)`,
    `CREATE TABLE IF NOT EXISTS inventory_login_attempts (
      email TEXT NOT NULL, ip TEXT NOT NULL DEFAULT '', attempted_at INTEGER NOT NULL)`
  ];
  for (const sql of statements) {
    try { await env.DB.prepare(sql).run(); } catch (_) {}
  }
  const alters = [
    `ALTER TABLE inventory_users ADD COLUMN role_level TEXT NOT NULL DEFAULT 'STAFF'`,
    `ALTER TABLE inventory_users ADD COLUMN allowed_pages_json TEXT`,
    `ALTER TABLE inventory_users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0`,
    `ALTER TABLE inventory_items ADD COLUMN item_code TEXT`,
    `ALTER TABLE inventory_items ADD COLUMN vendor TEXT NOT NULL DEFAULT ''`,
    `ALTER TABLE inventory_items ADD COLUMN unit_price REAL`,
    `ALTER TABLE inventory_balances ADD COLUMN batch_no TEXT NOT NULL DEFAULT ''`,
    `ALTER TABLE inventory_balances ADD COLUMN expiry_date TEXT NOT NULL DEFAULT ''`,
    `ALTER TABLE inventory_balances ADD COLUMN order_status TEXT NOT NULL DEFAULT ''`,
    `ALTER TABLE inventory_movements ADD COLUMN reversed_by_id TEXT`,
    `UPDATE inventory_users SET role_level = 'ADMIN' WHERE is_admin = 1 AND (role_level IS NULL OR role_level = 'STAFF')`
  ];
  for (const sql of alters) {
    try { await env.DB.prepare(sql).run(); } catch (_) {}
  }
}

// ensureSchema 只需在每個 Worker isolate 第一次請求時跑一次，
// 之後同一 isolate 的請求直接跳過，避免每次 API 都重跑建表/ALTER 檢查。
const schemaReadyByDb = new WeakMap();
function ensureSchemaOnce(env) {
  let p = schemaReadyByDb.get(env.DB);
  if (!p) {
    p = ensureSchema(env).catch((err) => {
      schemaReadyByDb.delete(env.DB);
      throw err;
    });
    schemaReadyByDb.set(env.DB, p);
  }
  return p;
}

async function getSyncVersion(env) {
  const row = await env.DB.prepare('SELECT version FROM inventory_sync_meta WHERE id = 1').first();
  return row ? row.version : 0;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (!url.pathname.startsWith('/api/')) {
      if (env.ASSETS) return env.ASSETS.fetch(request);
      return new Response(INDEX_HTML, {
        headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }
      });
    }

    try {
      if (!env.SESSION_SECRET || String(env.SESSION_SECRET).length < 32) {
        return json({ ok: false, error: '伺服器尚未設定 SESSION_SECRET（至少 32 字元），請聯繫管理者。' }, 500);
      }
      await ensureSchemaOnce(env);

      // 登出（同時讓舊 session 失效）
      if (url.pathname === '/api/logout' && request.method === 'POST') {
        const current = await getSessionUser(request, env);
        if (current) {
          await env.DB.prepare('UPDATE inventory_users SET session_version = session_version + 1 WHERE id = ?1')
            .bind(current.id).run();
        }
        return json({ ok: true }, 200, { 'Set-Cookie': sessionCookie('', 0) });
      }

      // 首次建立管理者（僅限資料庫尚無任何使用者時）
      if (url.pathname === '/api/setup' && request.method === 'POST') {
        const count = await env.DB.prepare('SELECT COUNT(*) AS c FROM inventory_users').first();
        if (count && count.c > 0) {
          return json({ ok: false, error: '系統已完成初始化，請直接登入。' }, 403);
        }
        const body = await request.json().catch(() => ({}));
        const name = String(body.name || '').trim();
        const email = String(body.email || '').trim().toLowerCase();
        const password = String(body.password || '');
        if (!name || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || password.length < 8) {
          return json({ ok: false, error: '請填姓名、有效 Email，密碼至少 8 碼。' }, 400);
        }
        const id = `user-${crypto.randomUUID()}`;
        await env.DB.prepare(
          `INSERT INTO inventory_users (id, name, email, zone, role_title, role_level, is_admin, password_hash, allowed_pages_json, is_active)
           VALUES (?1, ?2, ?3, '', '院所管理／總務', 'ADMIN', 1, ?4, ?5, 1)`
        ).bind(id, name, email, await hashPassword(password), JSON.stringify(VALID_PAGES)).run();
        const token = await signSession(env, id);
        return json({
          ok: true,
          user: { id, name, email, zone: '', roleTitle: '院所管理／總務', roleLevel: 'ADMIN', isAdmin: true, allowedPages: VALID_PAGES, passwordHash: '', active: true, avatar: name.slice(0, 1) }
        }, 200, { 'Set-Cookie': sessionCookie(token, SESSION_TTL_SECONDS) });
      }

      // 登入
      if (url.pathname === '/api/login' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const email = String(body.email || '').trim().toLowerCase();
        const password = String(body.password || '');
        if (!email || !password) {
          return json({ ok: false, error: '請輸入 Email 與密碼' }, 400);
        }
        const ip = request.headers.get('CF-Connecting-IP') || '';
        const since = Math.floor(Date.now() / 1000) - 15 * 60;
        const fails = await env.DB.prepare(
          'SELECT COUNT(*) AS c FROM inventory_login_attempts WHERE email = ?1 AND attempted_at >= ?2'
        ).bind(email, since).first();
        if (fails && fails.c >= 10) {
          return json({ ok: false, error: '登入失敗次數過多，請 15 分鐘後再試。' }, 429);
        }

        const u = await env.DB.prepare(
          'SELECT id, name, email, zone, role_title, role_level, is_admin, password_hash, allowed_pages_json, session_version, is_active FROM inventory_users WHERE lower(email) = ?1'
        ).bind(email).first();

        const passwordOk = u ? await verifyPassword(password, u.password_hash) : false;
        if (!u || !passwordOk || u.is_active !== 1) {
          await env.DB.prepare(
            'INSERT INTO inventory_login_attempts (email, ip, attempted_at) VALUES (?1, ?2, ?3)'
          ).bind(email, ip, Math.floor(Date.now() / 1000)).run();
          return json({ ok: false, error: '帳號或密碼錯誤，或此帳號已停用。' }, 401);
        }

        await env.DB.prepare('DELETE FROM inventory_login_attempts WHERE email = ?1').bind(email).run();

        // 舊明文密碼登入成功後，立即升級為雜湊
        if (!String(u.password_hash).startsWith('pbkdf2$')) {
          await env.DB.prepare('UPDATE inventory_users SET password_hash = ?1 WHERE id = ?2')
            .bind(await hashPassword(password), u.id).run();
        }

        const token = await signSession(env, u.id, u.session_version || 0);
        return json({ ok: true, user: toPublicUser(u) }, 200, {
          'Set-Cookie': sessionCookie(token, SESSION_TTL_SECONDS)
        });
      }

      // 以下 API 一律需要登入
      const sessionUser = await getSessionUser(request, env);
      if (!sessionUser) {
        return json({ ok: false, error: '尚未登入或登入已逾時，請重新登入。' }, 401);
      }
      const isAdmin = sessionUser.roleLevel === 'ADMIN';
      const isLeadOrAdmin = isAdmin || sessionUser.roleLevel === 'LEAD_ASSISTANT';
      const pages = sessionUser.allowedPages || [];

      // 輕量版本查詢：背景同步先問版本號，沒變就不必全量讀取。
      // 只讀 session 使用者 1 列 + 版本號 1 列；未登入或 session 失效一樣回 401。
      if (url.pathname === '/api/version' && request.method === 'GET') {
        return json({ ok: true, version: await getSyncVersion(env) });
      }

      // 讀取全部狀態
      if (url.pathname === '/api/bootstrap' && request.method === 'GET') {
        const [usersRes, locsRes, itemsRes, balsRes, movsRes, notifsRes, versionRes] = await env.DB.batch([
          env.DB.prepare('SELECT id, name, email, zone, role_title, role_level, is_admin, allowed_pages_json, is_active FROM inventory_users'),
          env.DB.prepare('SELECT id, name, floor, note, is_active FROM inventory_locations'),
          env.DB.prepare('SELECT id, item_code, name, category, tags_json, base_unit, vendor, unit_price, is_active FROM inventory_items'),
          env.DB.prepare('SELECT id, item_id, location_id, qty, min_threshold, updated_at, batch_no, expiry_date, order_status FROM inventory_balances'),
          env.DB.prepare('SELECT * FROM inventory_movements ORDER BY created_at DESC LIMIT 500'),
          env.DB.prepare('SELECT * FROM inventory_notifications ORDER BY created_at DESC LIMIT 200'),
          env.DB.prepare('SELECT version FROM inventory_sync_meta WHERE id = 1')
        ]);

        return json({
          ok: true,
          version: (versionRes.results && versionRes.results[0]) ? versionRes.results[0].version : 0,
          authenticatedUser: sessionUser,
          users: (usersRes.results || []).map(toPublicUser),
          locations: (locsRes.results || []).map(l => ({
            id: l.id, name: l.name, floor: l.floor, note: l.note, active: l.is_active === 1
          })),
          items: (itemsRes.results || []).map(i => ({
            id: i.id,
            itemCode: i.item_code,
            name: i.name,
            category: i.category,
            tags: safeParse(i.tags_json, []),
            baseUnit: i.base_unit,
            vendor: i.vendor || '',
            unitPrice: i.unit_price,
            active: i.is_active === 1
          })),
          balances: (balsRes.results || []).map(b => ({
            id: b.id, itemId: b.item_id, locationId: b.location_id,
            qty: b.qty, minThreshold: b.min_threshold, updatedAt: b.updated_at,
            batchNo: b.batch_no || '', expiryDate: b.expiry_date || '', orderStatus: b.order_status || ''
          })),
          movements: (movsRes.results || []).map(m => ({
            id: m.id, type: m.type, itemId: m.item_id, locationId: m.location_id,
            deltaQty: m.delta_qty, afterQty: m.after_qty, unit: m.unit,
            timestamp: m.created_at, operatorId: m.operator_sub,
            operatorName: m.operator_name, operatorEmail: m.operator_email,
            source: m.source_key || 'WEB_UI', note: m.note,
            reversedById: m.reversed_by_id || null, reversesId: m.reverses_id || null
          })),
          notifications: (notifsRes.results || []).map(n => ({
            id: n.id, type: n.type, timestamp: n.created_at,
            operatorId: n.operator_id, operatorName: n.operator_name, operatorEmail: n.operator_email,
            items: safeParse(n.items_json, []), note: n.note || '',
            hasLowStock: n.has_low_stock === 1,
            recipientIds: safeParse(n.recipient_ids_json, []),
            recipientNames: safeParse(n.recipient_names_json, []),
            readByIds: safeParse(n.read_by_ids_json, [])
          }))
        });
      }

      // 同步寫入（整包格式保留，但加身分、授權與版本衝突檢查）
      if (url.pathname === '/api/sync' && request.method === 'POST') {
        const payload = await request.json().catch(() => null);
        if (!payload || typeof payload !== 'object') {
          return json({ ok: false, error: '資料格式錯誤。' }, 400);
        }
        for (const key of ['users', 'locations', 'items', 'balances', 'movements', 'notifications']) {
          if (payload[key] !== undefined && (!Array.isArray(payload[key]) || payload[key].length > 5000)) {
            return json({ ok: false, error: '資料格式錯誤或筆數過多。' }, 400);
          }
        }

        if (Array.isArray(payload.balances)) {
          for (const b of payload.balances) {
            const qty = (b.qty === undefined || b.qty === '' || b.qty === null) ? null : Number(b.qty);
            const minThreshold = (b.minThreshold === undefined || b.minThreshold === '' || b.minThreshold === null) ? null : Number(b.minThreshold);
            if ((qty !== null && (!isFinite(qty) || qty < 0)) ||
                (minThreshold !== null && (!isFinite(minThreshold) || minThreshold < 0))) {
              return json({ ok: false, error: '庫存數量不可為負數。' }, 400);
            }
          }
        }

        const currentVersion = await getSyncVersion(env);
        if (payload.baseVersion !== currentVersion) {
          return json({
            ok: false,
            error: '資料已被其他裝置更新，本次修改未寫入。畫面將重新載入最新資料，請確認後再操作一次。',
            version: currentVersion
          }, 409);
        }

        const stmts = [];
        const canEditItems = isLeadOrAdmin || pages.includes('import') || pages.includes('items-master');
        const canEditLocations = isLeadOrAdmin || pages.includes('locations') || pages.includes('import');
        const canWriteInventory = isLeadOrAdmin || pages.some(p => ['stock-inbound', 'stock-in', 'stock-out', 'query', 'locations', 'items-master', 'import'].includes(p));

        // 使用者：僅管理者可變更；非管理者送出的 users 一律忽略
        if (isAdmin && Array.isArray(payload.users)) {
          if (payload.users.length === 0 || payload.users.length > 500) {
            return json({ ok: false, error: '使用者清單不可為空。' }, 400);
          }
          const emails = new Set();
          let activeAdmins = 0;
          let selfStillAdmin = false;
          for (const u of payload.users) {
            const email = String(u.email || '').trim().toLowerCase();
            if (!u.id || !String(u.name || '').trim() || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
              return json({ ok: false, error: '使用者姓名或 Email 格式錯誤。' }, 400);
            }
            if (emails.has(email)) {
              return json({ ok: false, error: `Email 重複：${email}` }, 400);
            }
            emails.add(email);
            const roleLevel = VALID_ROLES.includes(u.roleLevel) ? u.roleLevel : 'STAFF';
            if (roleLevel === 'ADMIN' && u.active !== false) activeAdmins++;
            if (u.id === sessionUser.id && roleLevel === 'ADMIN' && u.active !== false) selfStillAdmin = true;
            const newPassword = String(u.passwordHash || '');
            if (newPassword && !newPassword.startsWith('pbkdf2$') && newPassword.length < 8) {
              return json({ ok: false, error: `「${u.name}」的新密碼至少需 8 碼。` }, 400);
            }
          }
          if (activeAdmins === 0 || !selfStillAdmin) {
            return json({ ok: false, error: '不可刪除、停用或降級自己，也必須保留至少一位啟用中的管理者。' }, 400);
          }

          const existingRes = await env.DB.prepare('SELECT id, password_hash FROM inventory_users').all();
          const existingPasswords = new Map((existingRes.results || []).map(r => [r.id, r.password_hash]));

          const keepIds = payload.users.map(u => u.id);
          stmts.push(
            env.DB.prepare(`DELETE FROM inventory_users WHERE id NOT IN (${keepIds.map(() => '?').join(',')})`).bind(...keepIds)
          );
          for (const u of payload.users) {
            const roleLevel = VALID_ROLES.includes(u.roleLevel) ? u.roleLevel : 'STAFF';
            const allowedPages = Array.isArray(u.allowedPages)
              ? u.allowedPages.filter(p => VALID_PAGES.includes(p))
              : DEFAULT_PAGES[roleLevel];
            const supplied = String(u.passwordHash || '');
            let passwordHash;
            if (supplied.startsWith('pbkdf2$')) passwordHash = supplied;
            else if (supplied) passwordHash = await hashPassword(supplied);
            else passwordHash = existingPasswords.get(u.id) || '';
            if (!passwordHash) {
              return json({ ok: false, error: `「${u.name}」尚未設定密碼（至少 8 碼）。` }, 400);
            }
            stmts.push(
              env.DB.prepare(`
                INSERT INTO inventory_users (id, name, email, zone, role_title, role_level, is_admin, password_hash, allowed_pages_json, is_active)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                ON CONFLICT(id) DO UPDATE SET
                  name=excluded.name, email=excluded.email, zone=excluded.zone,
                  role_title=excluded.role_title, role_level=excluded.role_level, is_admin=excluded.is_admin,
                  password_hash=excluded.password_hash, allowed_pages_json=excluded.allowed_pages_json,
                  is_active=excluded.is_active
              `).bind(
                u.id, String(u.name).trim(), String(u.email).trim().toLowerCase(), u.zone || '',
                u.roleTitle || '', roleLevel, roleLevel === 'ADMIN' ? 1 : 0,
                passwordHash, JSON.stringify(allowedPages), u.active !== false ? 1 : 0
              )
            );
          }
        }

        if (canEditLocations && Array.isArray(payload.locations)) {
          for (const l of payload.locations) {
            if (!l.id || !String(l.name || '').trim()) continue;
            stmts.push(
              env.DB.prepare(`
                INSERT INTO inventory_locations (id, name, floor, note, is_active)
                VALUES (?1, ?2, ?3, ?4, ?5)
                ON CONFLICT(id) DO UPDATE SET name=excluded.name, floor=excluded.floor, note=excluded.note, is_active=excluded.is_active
              `).bind(l.id, String(l.name).trim(), l.floor || '', l.note || '', l.active !== false ? 1 : 0)
            );
          }
        }

        if (canEditItems && Array.isArray(payload.items)) {
          const usedCodes = new Set();
          for (const it of payload.items) {
            if (!it.id || !String(it.name || '').trim()) continue;
            let cleanCode = it.itemCode ? String(it.itemCode).trim() : null;
            if (cleanCode) {
              if (usedCodes.has(cleanCode)) cleanCode = `${cleanCode}-${String(it.id).slice(-3)}`;
              usedCodes.add(cleanCode);
            }
            const parsedPrice = (it.unitPrice === undefined || it.unitPrice === '' || it.unitPrice === null || isNaN(Number(it.unitPrice)))
              ? null
              : Number(it.unitPrice);
            stmts.push(
              env.DB.prepare(`
                INSERT INTO inventory_items (id, item_code, name, category, tags_json, base_unit, vendor, unit_price, is_active)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                ON CONFLICT(id) DO UPDATE SET
                  item_code=excluded.item_code, name=excluded.name, category=excluded.category,
                  tags_json=excluded.tags_json, base_unit=excluded.base_unit,
                  vendor=excluded.vendor, unit_price=excluded.unit_price, is_active=excluded.is_active
              `).bind(
                it.id, cleanCode, String(it.name).trim(), it.category || '',
                JSON.stringify(Array.isArray(it.tags) ? it.tags.map(String) : []),
                it.baseUnit || '', it.vendor || '', parsedPrice, it.active !== false ? 1 : 0
              )
            );
          }
        }

        // 原子占用版本號：同時送出的第二個請求會在這裡失敗，不會互相覆蓋
        const claim = await env.DB.prepare(
          'UPDATE inventory_sync_meta SET version = version + 1 WHERE id = 1 AND version = ?1'
        ).bind(currentVersion).run();
        if (!claim.meta || claim.meta.changes !== 1) {
          return json({
            ok: false,
            error: '資料已被其他裝置更新，本次修改未寫入。畫面將重新載入最新資料，請確認後再操作一次。',
            version: await getSyncVersion(env)
          }, 409);
        }
        const newVersion = currentVersion + 1;

        if (stmts.length > 0) {
          for (let i = 0; i < stmts.length; i += 100) {
            await env.DB.batch(stmts.slice(i, i + 100));
          }
          stmts.length = 0;
        }

        const [dbItemsRes, dbLocsRes] = await env.DB.batch([
          env.DB.prepare('SELECT id, name FROM inventory_items'),
          env.DB.prepare('SELECT id, name FROM inventory_locations')
        ]);
        const dbItemIdSet = new Set((dbItemsRes.results || []).map(r => r.id));
        const dbItemNameToId = new Map((dbItemsRes.results || []).map(r => [r.name, r.id]));
        const frontendItemIdToRealId = new Map();
        if (Array.isArray(payload.items)) {
          for (const it of payload.items) {
            frontendItemIdToRealId.set(it.id, dbItemIdSet.has(it.id) ? it.id : (dbItemNameToId.get(it.name) || it.id));
          }
        }
        const dbLocIdSet = new Set((dbLocsRes.results || []).map(r => r.id));
        const dbLocNameToId = new Map((dbLocsRes.results || []).map(r => [r.name, r.id]));
        const frontendLocIdToRealId = new Map();
        if (Array.isArray(payload.locations)) {
          for (const l of payload.locations) {
            frontendLocIdToRealId.set(l.id, dbLocIdSet.has(l.id) ? l.id : (dbLocNameToId.get(l.name) || l.id));
          }
        }

        if (canWriteInventory && Array.isArray(payload.balances)) {
          for (const b of payload.balances) {
            const qty = (b.qty === undefined || b.qty === '' || b.qty === null) ? null : Number(b.qty);
            const minThreshold = (b.minThreshold === undefined || b.minThreshold === '' || b.minThreshold === null) ? null : Number(b.minThreshold);
            if ((qty !== null && (!isFinite(qty) || qty < 0)) ||
                (minThreshold !== null && (!isFinite(minThreshold) || minThreshold < 0))) {
              return json({ ok: false, error: '庫存數量不可為負數。' }, 400);
            }
            const realItemId = frontendItemIdToRealId.get(b.itemId) || b.itemId;
            const realLocId = frontendLocIdToRealId.get(b.locationId) || b.locationId;
            if (!b.id || !dbItemIdSet.has(realItemId) || !dbLocIdSet.has(realLocId)) continue;
            stmts.push(
              env.DB.prepare(`
                INSERT INTO inventory_balances (id, item_id, location_id, qty, min_threshold, updated_at, batch_no, expiry_date, order_status)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                ON CONFLICT(item_id, location_id) DO UPDATE SET
                  qty=excluded.qty, min_threshold=excluded.min_threshold, updated_at=excluded.updated_at,
                  batch_no=excluded.batch_no, expiry_date=excluded.expiry_date, order_status=excluded.order_status
              `).bind(b.id, realItemId, realLocId, qty, minThreshold, b.updatedAt || new Date().toISOString(),
                String(b.batchNo || ''), String(b.expiryDate || ''),
                b.orderStatus === 'ORDERED' ? 'ORDERED' : '')
            );
          }
        }

        if (canWriteInventory && Array.isArray(payload.movements)) {
          for (const m of payload.movements) {
            const realItemId = frontendItemIdToRealId.get(m.itemId) || m.itemId;
            const realLocId = frontendLocIdToRealId.get(m.locationId) || m.locationId;
            if (!m.id || !dbItemIdSet.has(realItemId) || !dbLocIdSet.has(realLocId)) continue;
            // 操作者一律以登入身分為準，不接受前端自填（既有紀錄因 INSERT OR IGNORE 不受影響）
            stmts.push(
              env.DB.prepare(`
                INSERT OR IGNORE INTO inventory_movements (
                  id, type, item_id, location_id, delta_qty, after_qty, unit,
                  operator_sub, operator_name, operator_email, source_key, note, reverses_id, reversed_by_id, created_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
              `).bind(
                m.id, String(m.type || 'OUT'), realItemId, realLocId,
                Number(m.deltaQty) || 0,
                (m.afterQty === null || m.afterQty === undefined) ? null : Number(m.afterQty),
                m.unit || '', sessionUser.id, sessionUser.name, sessionUser.email,
                String(m.source || 'WEB_UI'), String(m.note || ''),
                m.reversesId || null, m.reversedById || null, m.timestamp || new Date().toISOString()
              )
            );
            if (m.reversedById) {
              stmts.push(
                env.DB.prepare('UPDATE inventory_movements SET reversed_by_id = ?1 WHERE id = ?2 AND (reversed_by_id IS NULL OR reversed_by_id = \'\')')
                  .bind(String(m.reversedById), m.id)
              );
            }
          }
        }

        if (Array.isArray(payload.notifications)) {
          for (const n of payload.notifications) {
            if (!n.id) continue;
            if (canWriteInventory) {
              stmts.push(
                env.DB.prepare(`
                  INSERT INTO inventory_notifications (
                    id, type, operator_id, operator_name, operator_email,
                    items_json, note, has_low_stock,
                    recipient_ids_json, recipient_names_json, read_by_ids_json, created_at
                  )
                  VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                  ON CONFLICT(id) DO UPDATE SET read_by_ids_json=excluded.read_by_ids_json
                `).bind(
                  n.id, n.type || 'STOCK_OUT_ALERT',
                  sessionUser.id, sessionUser.name, sessionUser.email,
                  JSON.stringify(Array.isArray(n.items) ? n.items : []),
                  String(n.note || ''), n.hasLowStock ? 1 : 0,
                  JSON.stringify(Array.isArray(n.recipientIds) ? n.recipientIds : []),
                  JSON.stringify(Array.isArray(n.recipientNames) ? n.recipientNames : []),
                  JSON.stringify(Array.isArray(n.readByIds) ? n.readByIds : []),
                  n.timestamp || new Date().toISOString()
                )
              );
            } else {
              // 無庫存寫入權限者只能更新已讀狀態
              stmts.push(
                env.DB.prepare('UPDATE inventory_notifications SET read_by_ids_json = ?1 WHERE id = ?2')
                  .bind(JSON.stringify(Array.isArray(n.readByIds) ? n.readByIds : []), n.id)
              );
            }
          }
        }

        if (stmts.length > 0) {
          for (let i = 0; i < stmts.length; i += 100) {
            await env.DB.batch(stmts.slice(i, i + 100));
          }
        }

        return json({ ok: true, version: newVersion });
      }

      return json({ ok: false, error: 'Not Found' }, 404);
    } catch (err) {
      console.error('inventory worker error', err && err.message);
      return json({ ok: false, error: '伺服器發生錯誤，請稍後再試。' }, 500);
    }
  }
};
