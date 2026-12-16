// Secret Santa API (Vercel Function) — storage: Upstash Redis REST (Vercel Marketplace)
//
// How it stays fair:
// 1. Registration phase: everyone claims their own name with a 4 digit PIN. Nothing is revealed yet,
//    so stealing someone's name gains nothing, and the real owner sees it's taken and says so.
// 2. The draw happens by itself only when all names are registered. Nobody presses a button, nobody sees it.
// 3. A paper opens only with its owner's PIN. 8 wrong tries lock it.
// 4. Every organizer action is written to a public log on the home page, so a secret reset is impossible.
const crypto = require('crypto');

const NAMES = ['يوحنا', 'مريان', 'ريان', 'فاروق', 'جورج', 'آدم', 'جميل', 'لمار', 'تولين', 'ماريا', 'نيسان', 'لورد'];
const DB_URL = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const DB_TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const MAX_FAILS = 8;
const ADMIN_MAX_FAILS = 10;
const ids = NAMES.map((_, i) => i);
const K = { pin: i => 'ss:pin:' + i, fail: i => 'ss:fail:' + i, seen: i => 'ss:seen:' + i, draw: 'ss:draw', log: 'ss:log', afail: 'ss:adminfail' };

async function redis(...cmd) {
  const res = await fetch(DB_URL, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + DB_TOKEN, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd),
  });
  const j = await res.json();
  if (j.error) throw new Error(j.error);
  return j.result;
}

const hash = (i, pin) => crypto.createHash('sha256').update('secret-santa-v3|' + i + '|' + pin).digest('hex');
const safeEq = (a, b) => typeof a === 'string' && typeof b === 'string' && a.length === b.length &&
  crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));

async function log(m) {
  await redis('LPUSH', K.log, JSON.stringify({ t: Date.now(), m }));
  await redis('LTRIM', K.log, 0, 29);
}

// One big circle (Sattolo): nobody gets themselves and no two people get each other.
// Created only once every name is registered.
async function ensureDraw(pins) {
  if (!pins.every(Boolean)) return null;
  let d = await redis('GET', K.draw);
  if (!d) {
    const a = ids.slice();
    for (let i = a.length - 1; i > 0; i--) {
      const j = crypto.randomInt(i);
      [a[i], a[j]] = [a[j], a[i]];
    }
    await redis('SET', K.draw, JSON.stringify(a), 'NX');
    d = await redis('GET', K.draw);
  }
  return JSON.parse(d);
}

async function status(admin) {
  const pins = await redis('MGET', ...ids.map(K.pin));
  const seen = await redis('MGET', ...ids.map(K.seen));
  const draw = await ensureDraw(pins);
  const logs = (await redis('LRANGE', K.log, 0, 29)).map(x => { try { return JSON.parse(x); } catch (e) { return null; } }).filter(Boolean);
  const out = { names: NAMES, registered: pins.map(Boolean), opened: seen.map(Boolean), drawn: !!draw, log: logs };
  if (admin) {
    const f = await redis('MGET', ...ids.map(K.fail));
    out.locked = f.map(x => +(x || 0) >= MAX_FAILS);
  }
  return out;
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (!DB_URL || !DB_TOKEN) return res.status(500).json({ error: 'nodb' });
  try {
    if (req.method === 'GET') return res.status(200).json(await status(false));
    if (req.method !== 'POST') return res.status(405).json({ error: 'method' });

    let b = req.body || {};
    if (typeof b === 'string') { try { b = JSON.parse(b); } catch (e) { b = {}; } }
    const i = Number(b.i);
    const validI = Number.isInteger(i) && i >= 0 && i < NAMES.length;

    // ---------- player ----------
    if (b.action === 'register' || b.action === 'open') {
      const pin = String(b.pin || '');
      if (!validI || !/^\d{4}$/.test(pin)) return res.status(400).json({ error: 'bad' });

      if (b.action === 'register') {
        const ok = (await redis('SET', K.pin(i), hash(i, pin), 'NX')) === 'OK';
        if (!ok) return res.status(409).json({ error: 'taken' });
        await redis('DEL', K.fail(i));
      } else {
        const fails = +((await redis('GET', K.fail(i))) || 0);
        if (fails >= MAX_FAILS) return res.status(423).json({ error: 'locked' });
        const stored = await redis('GET', K.pin(i));
        if (!stored) return res.status(404).json({ error: 'notreg' });
        if (!safeEq(stored, hash(i, pin))) {
          const now = await redis('INCR', K.fail(i));
          return res.status(403).json({ error: now >= MAX_FAILS ? 'locked' : 'pin', left: Math.max(0, MAX_FAILS - now) });
        }
        if (fails) await redis('DEL', K.fail(i));
      }

      const pins = await redis('MGET', ...ids.map(K.pin));
      const draw = await ensureDraw(pins);
      if (!draw) return res.status(200).json({ waiting: true, count: pins.filter(Boolean).length, total: NAMES.length });
      await redis('SET', K.seen(i), '1');
      return res.status(200).json({ to: NAMES[draw[i]] });
    }

    // ---------- organizer ----------
    if (typeof b.action === 'string' && b.action.startsWith('admin')) {
      const key = process.env.ADMIN_KEY;
      if (!key) return res.status(401).json({ error: 'nokey' });
      if (+((await redis('GET', K.afail)) || 0) >= ADMIN_MAX_FAILS) return res.status(429).json({ error: 'adminlock' });
      if (!safeEq(String(b.key || ''), key)) {
        await redis('INCR', K.afail);
        await redis('EXPIRE', K.afail, 3600);
        return res.status(401).json({ error: 'key' });
      }
      await redis('DEL', K.afail);
      const drawn = !!(await redis('EXISTS', K.draw));

      if (b.action === 'admin-reset') {
        if (!validI) return res.status(400).json({ error: 'bad' });
        await redis('DEL', K.pin(i), K.fail(i), K.seen(i));
        await log('المنظم صفّر رمز ' + NAMES[i] + (drawn ? ' بعد القرعة' : '') + '.');
      } else if (b.action === 'admin-unlock') {
        if (!validI) return res.status(400).json({ error: 'bad' });
        await redis('DEL', K.fail(i));
        await log('المنظم فتح القفل عن ورقة ' + NAMES[i] + '.');
      } else if (b.action === 'admin-redraw') {
        await redis('DEL', K.draw, ...ids.map(K.seen));
        await log('المنظم عمل قرعة جديدة. القرعة القديمة راحت، وكل واحد لازم يفتح ورقتو من جديد.');
      } else if (b.action === 'admin-wipe') {
        await redis('DEL', K.draw, K.log, ...ids.flatMap(x => [K.pin(x), K.fail(x), K.seen(x)]));
        await log('المنظم مسح كل إشي وبلّش اللعبة من الصفر. كل واحد يسجّل من جديد.');
      }
      return res.status(200).json(await status(true));
    }
    return res.status(400).json({ error: 'action' });
  } catch (e) {
    return res.status(500).json({ error: 'server' });
  }
};
