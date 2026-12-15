const {
  getSql,
  ensureTables,
  hashPassword,
  verifyPassword,
  getSessionUser,
  setSessionCookie,
  clearSessionCookie,
} = require('./_db');

module.exports = async function handler(req, res) {
  try {
    if (req.method === 'GET') {
      const user = getSessionUser(req);
      return res.status(200).json({ user });
    }

    if (req.method !== 'POST') {
      return res.status(405).json({ error: 'Method not allowed' });
    }

    const action = req.query.action || req.body?.action;

    if (action === 'logout') {
      clearSessionCookie(res);
      return res.status(200).json({ ok: true });
    }

    const email = (req.body?.email || '').trim().toLowerCase();
    const password = req.body?.password || '';

    if (!email || !password) {
      return res.status(400).json({ error: '請輸入 Email 與密碼' });
    }

    const sql = getSql();
    await ensureTables(sql);

    if (action === 'register') {
      if (password.length < 6) {
        return res.status(400).json({ error: '密碼至少需要 6 個字元' });
      }
      const existing = await sql`SELECT id FROM users WHERE email = ${email}`;
      if (existing.length > 0) {
        return res.status(409).json({ error: '這個 Email 已經註冊過了' });
      }
      const passwordHash = hashPassword(password);
      const rows = await sql`
        INSERT INTO users (email, password_hash)
        VALUES (${email}, ${passwordHash})
        RETURNING id, email
      `;
      const user = rows[0];
      setSessionCookie(res, user);
      return res.status(201).json({ user });
    }

    if (action === 'login') {
      const rows = await sql`
        SELECT id, email, password_hash FROM users WHERE email = ${email}
      `;
      const user = rows[0];
      if (!user || !verifyPassword(password, user.password_hash)) {
        return res.status(401).json({ error: 'Email 或密碼錯誤' });
      }
      setSessionCookie(res, user);
      return res.status(200).json({ user: { id: user.id, email: user.email } });
    }

    return res.status(400).json({ error: '未知的操作' });
  } catch (err) {
    console.error('Auth error:', err);
    return res.status(500).json({ error: '伺服器錯誤，請稍後再試' });
  }
};
