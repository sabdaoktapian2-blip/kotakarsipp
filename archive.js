const { get, checkUrl, tokenFor, archive } = require('../lib/core');
const hits = new Map(); // per-instance limit only; see replica/backend.md

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Gunakan POST' });
  const ip = req.headers['x-forwarded-for'] || '?', now = Date.now();
  const recent = (hits.get(ip) || []).filter(t => now - t < 60000);
  if (recent.length >= 6) return res.status(429).json({ error: 'Terlalu sering. Tunggu satu menit.' });
  hits.set(ip, [...recent, now]);
  try {
    const { url, action, rename, noMedia, flatten } = req.body || {};
    const u = checkUrl(url), token = tokenFor(u.hostname);
    if (action === 'token') return res.status(200).json({ token, file: `https://${u.hostname}/.well-known/kotakarsip.txt` });
    let proof = '';
    try { proof = (await get(`https://${u.hostname}/.well-known/kotakarsip.txt`, 1000)).body.toString().trim(); } catch {}
    if (proof !== token) return res.status(403).json({ error: 'Kepemilikan belum terbukti. Pasang berkas verifikasi dulu.' });
    const out = await archive(u.href, { rename, noMedia, flatten });
    res.setHeader('content-type', 'application/zip');
    res.setHeader('content-disposition', `attachment; filename="${u.hostname.replace(/[^\w.-]/g, '')}.zip"`);
    res.status(200).send(out);
  } catch (e) { res.status(400).json({ error: e.message }); }
};
