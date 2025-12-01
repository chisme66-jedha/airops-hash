// api/hash-user.js
const crypto = require('crypto');

module.exports = (req, res) => {
  try {
    // allow preflight
    if (req.method === 'OPTIONS') {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
      return res.status(204).end();
    }

    const userId = req.query.userId || (req.body && req.body.userId);
    if (!userId) return res.status(400).json({ error: 'userId required' });

    const API_KEY = process.env.AIROPS_API_KEY;
    if (!API_KEY) return res.status(500).json({ error: 'Server missing AIROPS_API_KEY' });

    const hash = crypto.createHmac('sha256', API_KEY).update(String(userId)).digest('hex');

    // Allow calls from Bubble (change origin for production if needed)
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

    return res.json({ hashedUserId: hash });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'internal' });
  }
};
