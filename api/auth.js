const crypto = require('crypto');
const {
  getPool,
  ensureTables,
  getSessionUser,
  setSessionCookie,
  clearSessionCookie,
} = require('./_db');

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const [salt, key] = storedHash.split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

module.exports = async function handler(req, res) {
  try {
    await ensureTables();
    const db = getPool();

    if (req.method === 'GET') {
      const user = getSessionUser(req);
      if (!user) return res.status(200).json({ user: null });
      return res.status(200).json({ user: { id: user.id, username: user.username } });
    }

    if (req.method !== 'POST') {
      return res.status(405).json({ error: 'Method not allowed' });
    }

    const { action, username, password } = req.body || {};

    if (action === 'logout') {
      clearSessionCookie(res);
      return res.status(200).json({ ok: true });
    }

    const cleanUser = (username || '').trim();
    if (!cleanUser || !password) {
      return res.status(400).json({ error: '請輸入帳號與密碼' });
    }

    if (action === 'register') {
      if (password.length < 4) {
        return res.status(400).json({ error: '密碼至少需要 4 個字元' });
      }
      const existing = await db.query('SELECT id FROM users WHERE username = $1', [cleanUser]);
      if (existing.rows.length > 0) {
        return res.status(409).json({ error: '這個帳號已經被註冊過了' });
      }
      const pwHash = hashPassword(password);
      const inserted = await db.query(
        'INSERT INTO users (username, password_hash) VALUES ($1, $2) RETURNING id, username',
        [cleanUser, pwHash]
      );
      const newUser = inserted.rows[0];
      setSessionCookie(res, { id: newUser.id, username: newUser.username });
      return res.status(201).json({ user: newUser });
    }

    if (action === 'login') {
      const found = await db.query(
        'SELECT id, username, password_hash FROM users WHERE username = $1',
        [cleanUser]
      );
      if (found.rows.length === 0 || !verifyPassword(password, found.rows[0].password_hash)) {
        return res.status(401).json({ error: '帳號或密碼錯誤' });
      }
      const user = { id: found.rows[0].id, username: found.rows[0].username };
      setSessionCookie(res, user);
      return res.status(200).json({ user });
    }

    return res.status(400).json({ error: '不支援的操作' });
  } catch (err) {
    console.error('Auth error:', err);
    return res.status(500).json({ error: '伺服器錯誤，請稍後再試' });
  }
};
