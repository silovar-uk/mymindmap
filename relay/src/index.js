// マインドマップのクラウド保存と、端末どうしの連携。
// 中身・マップ名・端末名は端末側で暗号化され、鍵はここには届かない。
import { DurableObject } from 'cloudflare:workers';

const MIN = 60e3, DAY = 86400e3;
const INVITE_MS = 10 * MIN, GROUP_MS = 180 * DAY;
const MAX_BODY = 1.5e6, MAX_NAME = 2000, MAX_DEVICES = 8, MAX_MAPS = 300;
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
    if (!this.empty) this.prepare();
  }
  // 当てずっぽうの問い合わせで空の箱を残さないよう、表は書き込むときに作る
  get empty() { return !this.sql.exec("SELECT 1 FROM sqlite_master WHERE name='devices'").toArray().length; }
  prepare() {
    this.sql.exec(`CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, token TEXT, name TEXT, seen INTEGER);
      CREATE TABLE IF NOT EXISTS maps(id TEXT PRIMARY KEY, rev INTEGER, sender TEXT, at INTEGER, name TEXT, blob TEXT);
      CREATE TABLE IF NOT EXISTS info(k TEXT PRIMARY KEY, v TEXT);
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
    const last = this.rows('SELECT MAX(seen) s FROM devices')[0]?.s || 0;
    // 保存したマップがある組は、使っていなくても消さない
    if (last <= now - GROUP_MS && !this.count()) return this.ctx.storage.deleteAll();
    await this.ctx.storage.setAlarm(now + DAY);
  }
  count() { return this.rows('SELECT COUNT(*) c FROM maps WHERE blob IS NOT NULL')[0]?.c || 0; }
  info(k) { return this.rows('SELECT v FROM info WHERE k=?', k)[0]?.v ?? null; }
  setInfo(k, v) { this.sql.exec('INSERT OR REPLACE INTO info VALUES(?,?)', k, v); }
  nextRev() { const n = Number(this.info('rev') || 0) + 1; this.setInfo('rev', String(n)); return n; }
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
  // items は、前の版のページを開いたままの端末のために空で返す
  async list(id, token, since) {
    if (!this.auth(id, token)) return fail(401, 'unlinked');
    return ok({
      devices: this.rows('SELECT id,name,seen FROM devices ORDER BY rowid'),
      items: [],
      rev: Number(this.info('rev') || 0),
      recovery: !!this.info('recovery'),
      maps: this.rows('SELECT id,rev,sender,at,name,blob IS NULL gone FROM maps WHERE rev>? ORDER BY rev', since)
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
    // 復元コードがあれば、端末が1台もなくなっても残す
    if (!this.rows('SELECT 1 FROM devices LIMIT 1').length && !this.info('recovery')) await this.ctx.storage.deleteAll();
    return ok();
  }
  async close(id, token) {
    if (!this.auth(id, token)) return fail(401, 'unlinked');
    if (this.rows('SELECT COUNT(*) c FROM devices')[0].c > 1) return fail(409, 'in-use');
    await this.ctx.storage.deleteAll();
    return ok();
  }
  // ---- クラウド保存。base は端末が最後に見た版で、違っていれば上書きしない
  async save(id, token, map, base, name, blob) {
    if (!this.auth(id, token)) return fail(401, 'unlinked');
    const old = this.rows('SELECT rev,blob IS NULL gone FROM maps WHERE id=?', map)[0];
    if (old && !old.gone && old.rev !== base) return fail(409, 'newer');
    if ((!old || old.gone) && this.count() >= MAX_MAPS) return fail(409, 'cloud-full');
    const rev = this.nextRev();
    this.sql.exec('INSERT OR REPLACE INTO maps VALUES(?,?,?,?,?,?)', map, rev, id, Date.now(), name, blob);
    return ok({ rev });
  }
  async read(id, token, map) {
    if (!this.auth(id, token)) return fail(401, 'unlinked');
    const m = this.rows('SELECT rev,sender,at,blob FROM maps WHERE id=? AND blob IS NOT NULL', map)[0];
    return m ? ok(m) : fail(404, 'no-map');
  }
  async erase(id, token, map) {
    if (!this.auth(id, token)) return fail(401, 'unlinked');
    this.sql.exec('UPDATE maps SET blob=NULL,name=NULL,rev=?,sender=?,at=? WHERE id=?', this.nextRev(), id, Date.now(), map);
    return ok();
  }
  // ---- 復元コード。新しく作ると前のものは使えなくなる
  async setRecovery(id, token, rid) {
    if (!this.auth(id, token)) return fail(401, 'unlinked');
    const old = this.info('recovery');
    this.setInfo('recovery', rid);
    return ok({ old });
  }
  async isRecovery(rid) { return !this.empty && this.info('recovery') === rid; }
  async recover(rid, id, token, name) {
    if (!await this.isRecovery(rid)) return fail(404, 'expired');
    const all = this.rows('SELECT id FROM devices ORDER BY seen');
    if (all.some(d => d.id === id)) return fail(409, 'exists');
    // いっぱいのときは、いちばん長く使っていない端末と入れ替える
    if (all.length >= MAX_DEVICES) this.sql.exec('DELETE FROM devices WHERE id=?', all[0].id);
    this.sql.exec('INSERT INTO devices VALUES(?,?,?,?)', id, token, name, Date.now());
    return ok();
  }
  async keep(value) { await this.ctx.storage.put('recovery', value); }
  async kept() { return await this.ctx.storage.get('recovery') || null; }
  async wipe() { await this.ctx.storage.deleteAll(); }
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
  const url = new URL(req.url);
  const [, kind, key, sub, item] = url.pathname.split('/');
  if (req.method === 'GET' && kind === 'health') return ok({ ok: true, v: 2 });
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

  const kept = async () => {
    const k = await box('r:' + key).kept();
    return k && await box('g:' + k.gid).isRecovery(key) ? k : null;
  };
  if (route === 'GET r') {
    if (await limited()) return fail(429, 'busy');
    const k = await kept();
    return k ? ok({ blob: k.blob }) : fail(404, 'expired');
  }

  if (!ID.test(me) || !token) return fail(401, 'unlinked');
  if (kind === 'r') {
    if (await limited()) return fail(429, 'busy');
    if (route === 'POST r') {
      if (!ID.test(body.gid || '') || !isBlob(body.blob) || body.blob.length > 4000) return fail(400, 'bad-recovery');
      const g = box('g:' + body.gid), seen = await g.check(me, token);
      if (seen.status !== 200) return seen;
      await box('r:' + key).keep({ gid: body.gid, blob: body.blob });
      const set = await g.setRecovery(me, token, key);
      if (set.body.old && set.body.old !== key) await box('r:' + set.body.old).wipe();
      return ok();
    }
    if (route === 'POST r/join') {
      if (!isName(body.name)) return fail(400, 'bad-name');
      const k = await kept();
      return k ? box('g:' + k.gid).recover(key, me, token, body.name) : fail(404, 'expired');
    }
  }
  if (kind === 'g') {
    const g = box('g:' + key);
    switch (route) {
      case 'POST g':
        if (!isName(body.name)) return fail(400, 'bad-name');
        return await limited() ? fail(429, 'busy') : g.create(me, token, body.name);
      case 'GET g': return g.list(me, token, Number(url.searchParams.get('since')) || 0);
      case 'DELETE g': return g.close(me, token);
      case 'PATCH g': return isName(body.name) ? g.rename(me, token, body.name) : fail(400, 'bad-name');
      case 'GET g/maps': return g.read(me, token, String(item));
      case 'POST g/maps':
        if (!ID.test(item || '') || !isName(body.name) || !isBlob(body.blob)) return fail(400, 'bad-map');
        return g.save(me, token, item, Number(body.base) || 0, body.name, body.blob);
      case 'DELETE g/maps': return g.erase(me, token, String(item));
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
