// マインドマップの端末間の中継役。
// 中身と端末名は送る側で暗号化され、鍵はここには届かない。受け取られたものはすぐ、残りも7日で消す。
import { DurableObject } from 'cloudflare:workers';

const MIN = 60e3, DAY = 86400e3;
const INVITE_MS = 10 * MIN, ITEM_MS = 7 * DAY, GROUP_MS = 180 * DAY;
const MAX_BODY = 1.5e6, MAX_NAME = 400, MAX_DEVICES = 8, MAX_WAITING = 20;
const ID = /^[A-Za-z0-9_-]{16,64}$/;

const fail = (status, error) => ({ status, body: { error } });
const ok = (body = { ok: true }) => ({ status: 200, body });
async function digest(text) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return btoa(String.fromCharCode(...new Uint8Array(d)));
}
const isName = v => typeof v === 'string' && v.length > 0 && v.length <= MAX_NAME;
const isBlob = v => typeof v === 'string' && v.length > 0 && v.length <= MAX_BODY;

export class Box extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
  }
  // 当てずっぽうの問い合わせで空の箱を残さないよう、表は書き込むときに作る
  get empty() { return !this.sql.exec("SELECT 1 FROM sqlite_master WHERE name='devices'").toArray().length; }
  prepare() {
    this.sql.exec(`CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, token TEXT, name TEXT, seen INTEGER);
      CREATE TABLE IF NOT EXISTS items(id TEXT PRIMARY KEY, target TEXT, sender TEXT, at INTEGER, blob TEXT);
      CREATE TABLE IF NOT EXISTS invite(one INTEGER PRIMARY KEY, gid TEXT, blob TEXT, reply TEXT, used INTEGER, until INTEGER);`);
  }
  rows(q, ...a) { return this.empty ? [] : this.sql.exec(q, ...a).toArray(); }
  async plan(at) {
    const now = await this.ctx.storage.getAlarm();
    if (!now || now > at) await this.ctx.storage.setAlarm(at);
  }
  async alarm() {
    const now = Date.now();
    if (this.empty) return;
    const invite = this.rows('SELECT until FROM invite')[0];
    if (invite) {
      if (invite.until <= now) return this.ctx.storage.deleteAll();
      return this.ctx.storage.setAlarm(invite.until);
    }
    this.sql.exec('DELETE FROM items WHERE at<=?', now - ITEM_MS);
    const last = this.rows('SELECT MAX(seen) s FROM devices')[0]?.s || 0;
    if (last <= now - GROUP_MS) return this.ctx.storage.deleteAll();
    await this.ctx.storage.setAlarm(now + DAY);
  }
  auth(id, token) {
    const d = this.rows('SELECT token,seen FROM devices WHERE id=?', id)[0];
    if (!d || d.token !== token) return false;
    if (Date.now() - d.seen > 10 * MIN) this.sql.exec('UPDATE devices SET seen=? WHERE id=?', Date.now(), id);
    return true;
  }
  // ---- 端末の組
  async create(id, token, name) {
    if (this.rows('SELECT 1 FROM devices LIMIT 1').length) return fail(409, 'exists');
    this.prepare();
    this.sql.exec('INSERT INTO devices VALUES(?,?,?,?)', id, token, name, Date.now());
    await this.plan(Date.now() + DAY);
    return ok();
  }
  async add(id, token, name) {
    const all = this.rows('SELECT id FROM devices');
    if (!all.length) return fail(410, 'gone');
    if (all.some(d => d.id === id)) return fail(409, 'exists');
    if (all.length >= MAX_DEVICES) return fail(409, 'full');
    this.sql.exec('INSERT INTO devices VALUES(?,?,?,?)', id, token, name, Date.now());
    return ok();
  }
  async list(id, token) {
    if (!this.auth(id, token)) return fail(401, 'unlinked');
    return ok({
      devices: this.rows('SELECT id,name,seen FROM devices ORDER BY rowid'),
      items: this.rows('SELECT id,sender,at,blob FROM items WHERE target=? AND at>? ORDER BY at LIMIT 3', id, Date.now() - ITEM_MS)
    });
  }
  async rename(id, token, name) {
    if (!this.auth(id, token)) return fail(401, 'unlinked');
    this.sql.exec('UPDATE devices SET name=? WHERE id=?', name, id);
    return ok();
  }
  async remove(id, token, target) {
    if (!this.auth(id, token)) return fail(401, 'unlinked');
    this.sql.exec('DELETE FROM devices WHERE id=?', target);
    this.sql.exec('DELETE FROM items WHERE target=?', target);
    if (!this.rows('SELECT 1 FROM devices LIMIT 1').length) await this.ctx.storage.deleteAll();
    return ok();
  }
  async send(id, token, to, blob) {
    if (!this.auth(id, token)) return fail(401, 'unlinked');
    const known = new Set(this.rows('SELECT id FROM devices').map(d => d.id));
    const targets = [...new Set(to)].filter(t => known.has(t) && t !== id);
    if (!targets.length) return fail(404, 'no-target');
    for (const t of targets) if (this.rows('SELECT COUNT(*) c FROM items WHERE target=?', t)[0].c >= MAX_WAITING) return fail(409, 'inbox-full');
    for (const t of targets) this.sql.exec('INSERT INTO items VALUES(?,?,?,?,?)', crypto.randomUUID(), t, id, Date.now(), blob);
    return ok({ sent: targets.length });
  }
  async take(id, token, item) {
    if (!this.auth(id, token)) return fail(401, 'unlinked');
    this.sql.exec('DELETE FROM items WHERE id=? AND target=?', item, id);
    return ok();
  }
  async check(id, token) { return this.auth(id, token) ? ok() : fail(401, 'unlinked'); }
  // ---- 招待（10分・1回だけ）
  async open(gid, blob) {
    if (this.rows('SELECT 1 FROM invite').length) return fail(409, 'exists');
    this.prepare();
    const until = Date.now() + INVITE_MS;
    this.sql.exec('INSERT INTO invite VALUES(1,?,?,NULL,0,?)', gid, blob, until);
    await this.ctx.storage.setAlarm(until);
    return ok({ until });
  }
  invite() {
    const i = this.rows('SELECT * FROM invite')[0];
    return i && i.until > Date.now() ? i : null;
  }
  async peek() {
    const i = this.invite();
    return i ? ok({ used: !!i.used, blob: i.used ? null : i.blob, reply: i.reply }) : fail(404, 'expired');
  }
  async use(reply = null) {
    const i = this.invite();
    if (!i) return fail(404, 'expired');
    if (i.used) return fail(409, 'used');
    this.sql.exec('UPDATE invite SET used=1,reply=?,blob=NULL', reply);
    return ok({ gid: i.gid });
  }
}

async function handle(req, env) {
  const [, kind, key, sub, item] = new URL(req.url).pathname.split('/');
  if (req.method === 'GET' && kind === 'health') return ok();
  if (!ID.test(key || '')) return fail(404, 'not-found');
  if (Number(req.headers.get('content-length')) > MAX_BODY + 1000) return fail(413, 'too-large');
  const me = req.headers.get('x-device') || '';
  const bearer = (req.headers.get('authorization') || '').replace(/^Bearer /, '');
  const token = ID.test(bearer) && await digest(bearer);
  const box = name => env.BOX.get(env.BOX.idFromName(name));
  let body = {};
  if (req.method === 'POST' || req.method === 'PATCH') {
    const text = await req.text();
    if (text.length > MAX_BODY + 1000) return fail(413, 'too-large');
    try { body = JSON.parse(text) || {}; } catch { return fail(400, 'bad-json'); }
  }
  const limited = async () => env.LIMIT && !(await env.LIMIT.limit({ key: req.headers.get('cf-connecting-ip') || 'local' })).success;
  const route = req.method + ' ' + kind + (sub ? '/' + sub : '');

  // 招待を読むのは、コードを知っている端末だけ
  if (route === 'GET i') return box('i:' + key).peek();

  if (!ID.test(me) || !token) return fail(401, 'unlinked');
  if (kind === 'g') {
    const g = box('g:' + key);
    switch (route) {
      case 'POST g':
        if (!isName(body.name)) return fail(400, 'bad-name');
        return await limited() ? fail(429, 'busy') : g.create(me, token, body.name);
      case 'GET g': return g.list(me, token);
      case 'PATCH g': return isName(body.name) ? g.rename(me, token, body.name) : fail(400, 'bad-name');
      case 'POST g/items':
        if (!Array.isArray(body.to) || body.to.length > MAX_DEVICES || !isBlob(body.blob)) return fail(400, 'bad-item');
        return g.send(me, token, body.to.map(String), body.blob);
      case 'DELETE g/items': return g.take(me, token, String(item));
      case 'DELETE g/devices': return g.remove(me, token, String(item));
    }
  }
  if (kind === 'i') {
    const i = box('i:' + key);
    if (await limited()) return fail(429, 'busy');
    if (route === 'POST i') {
      if (!ID.test(body.gid || '') || !isName(body.blob?.slice?.(0, 1)) || body.blob.length > 4000) return fail(400, 'bad-invite');
      const seen = await box('g:' + body.gid).check(me, token);
      return seen.status === 200 ? i.open(body.gid, body.blob) : seen;
    }
    if (route === 'POST i/reply') return typeof body.blob === 'string' && body.blob.length <= 4000 ? i.use(body.blob) : fail(400, 'bad-invite');
    if (route === 'POST i/join') {
      if (!isName(body.name)) return fail(400, 'bad-name');
      const used = await i.use();
      return used.status === 200 ? box('g:' + used.body.gid).add(me, token, body.name) : used;
    }
  }
  return fail(404, 'not-found');
}

export default {
  async fetch(req, env) {
    const origin = req.headers.get('origin') || '';
    const allowed = env.ORIGINS.split(',').includes(origin);
    const headers = { 'cache-control': 'no-store', vary: 'origin', 'x-content-type-options': 'nosniff' };
    if (allowed) Object.assign(headers, {
      'access-control-allow-origin': origin,
      'access-control-allow-headers': 'authorization,content-type,x-device',
      'access-control-allow-methods': 'GET,POST,PATCH,DELETE',
      'access-control-max-age': '86400'
    });
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers });
    if (!allowed) return Response.json({ error: 'origin' }, { status: 403, headers });
    try {
      const r = await handle(req, env);
      return Response.json(r.body, { status: r.status, headers });
    } catch (e) {
      console.error(e);
      return Response.json({ error: 'server' }, { status: 500, headers });
    }
  }
};
