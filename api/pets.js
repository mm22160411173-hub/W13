const { getSql, ensureTables, getSessionUser } = require('./_db');

module.exports = async function handler(req, res) {
  const user = getSessionUser(req);
  if (!user) {
    return res.status(401).json({ error: '請先登入' });
  }

  try {
    const sql = getSql();
    await ensureTables(sql);

    if (req.method === 'GET') {
      const pets = await sql`
        SELECT id, name, species, size, notes, created_at
        FROM pets
        WHERE user_id = ${user.id}
        ORDER BY created_at DESC
      `;
      return res.status(200).json({ pets });
    }

    if (req.method === 'POST') {
      const name = (req.body?.name || '').trim();
      const species = (req.body?.species || '').trim();
      const size = (req.body?.size || '').trim();
      const notes = (req.body?.notes || '').trim();

      if (!name || !species || !size) {
        return res.status(400).json({ error: '請填寫毛孩名字、種類與體型' });
      }

      const rows = await sql`
        INSERT INTO pets (user_id, name, species, size, notes)
        VALUES (${user.id}, ${name}, ${species}, ${size}, ${notes})
        RETURNING id, name, species, size, notes, created_at
      `;
      return res.status(201).json({ pet: rows[0] });
    }

    if (req.method === 'DELETE') {
      const id = Number(req.query.id);
      if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({ error: '無效的毛孩 ID' });
      }
      const deleted = await sql`
        DELETE FROM pets
        WHERE id = ${id} AND user_id = ${user.id}
        RETURNING id
      `;
      if (deleted.length === 0) {
        return res.status(404).json({ error: '找不到這筆毛孩資料' });
      }
      return res.status(200).json({ ok: true });
    }

    return res.status(405).json({ error: 'Method not allowed' });
  } catch (err) {
    console.error('Pets API error:', err);
    return res.status(500).json({ error: '伺服器錯誤，請稍後再試' });
  }
};
