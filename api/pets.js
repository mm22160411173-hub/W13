const { getPool, ensureTables, getSessionUser } = require('./_db');

module.exports = async function handler(req, res) {
  try {
    const user = getSessionUser(req);
    if (!user) {
      return res.status(401).json({ error: '請先登入會員' });
    }

    await ensureTables();
    const db = getPool();

    if (req.method === 'GET') {
      const result = await db.query(
        'SELECT id, name, species, size, notes, created_at FROM pets WHERE user_id = $1 ORDER BY id DESC',
        [user.id]
      );
      return res.status(200).json({ pets: result.rows });
    }

    if (req.method === 'POST') {
      const { name, species, size, notes } = req.body || {};
      const cleanName = (name || '').trim();
      const cleanSpecies = (species || '').trim();
      const cleanSize = (size || '').trim();
      const cleanNotes = (notes || '').trim();

      if (!cleanName || !cleanSpecies || !cleanSize) {
        return res.status(400).json({ error: '請填寫毛孩名字、種類與體型' });
      }

      const inserted = await db.query(
        'INSERT INTO pets (user_id, name, species, size, notes) VALUES ($1, $2, $3, $4, $5) RETURNING id, name, species, size, notes, created_at',
        [user.id, cleanName, cleanSpecies, cleanSize, cleanNotes]
      );
      return res.status(201).json({ pet: inserted.rows[0] });
    }

    if (req.method === 'DELETE') {
      const petId = Number(req.query.id || (req.body && req.body.id));
      if (!petId) {
        return res.status(400).json({ error: '缺少毛孩編號' });
      }
      const deleted = await db.query(
        'DELETE FROM pets WHERE id = $1 AND user_id = $2 RETURNING id',
        [petId, user.id]
      );
      if (deleted.rows.length === 0) {
        return res.status(404).json({ error: '找不到這筆毛孩資料，或您沒有權限刪除' });
      }
      return res.status(200).json({ ok: true });
    }

    return res.status(405).json({ error: 'Method not allowed' });
  } catch (err) {
    console.error('Pets error:', err);
    return res.status(500).json({ error: '伺服器錯誤，請稍後再試' });
  }
};
