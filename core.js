const https = require('https'), dns = require('dns'), net = require('net'), zlib = require('zlib'), crypto = require('crypto'), path = require('path').posix;

const blocked = new net.BlockList();
for (const [a, p] of [['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],['172.16.0.0',12],['192.0.0.0',24],['192.168.0.0',16],['198.18.0.0',15],['224.0.0.0',3]]) blocked.addSubnet(a, p, 'ipv4');

// IPv4 only: simplest way to keep private networks out
function safeLookup(host, opts, cb) {
  dns.lookup(host, { all: true, family: 4 }, (err, list) => {
    if (err) return cb(err);
    if (!list.length || list.some(x => blocked.check(x.address, 'ipv4'))) return cb(new Error('Alamat tujuan tidak diizinkan'));
    opts && opts.all ? cb(null, list) : cb(null, list[0].address, 4);
  });
}
function checkUrl(input) {
  const u = new URL(input);
  if (u.protocol !== 'https:' || u.port || u.username || u.password || net.isIP(u.hostname) || u.hostname.startsWith('['))
    throw new Error('Gunakan alamat https:// dengan nama domain biasa');
  return u;
}
function get(input, max, hops = 0) {
  const u = checkUrl(input);
  return new Promise((ok, no) => {
    const req = https.get(u, { lookup: safeLookup, timeout: 8000, headers: { 'user-agent': 'Kotakarsip/0.1', 'accept-encoding': 'identity' } }, res => {
      if ([301,302,307,308].includes(res.statusCode) && res.headers.location) {
        res.resume();
        const next = new URL(res.headers.location, u);
        if (next.hostname !== u.hostname || hops > 3) return no(new Error('Pengalihan ke domain lain ditolak'));
        return ok(get(next.href, max, hops + 1));
      }
      if (res.statusCode !== 200) { res.resume(); return no(new Error('Situs membalas ' + res.statusCode)); }
      const chunks = []; let n = 0;
      res.on('data', c => { n += c.length; if (n > max) req.destroy(new Error('Ukuran melebihi batas')); else chunks.push(c); });
      res.on('end', () => ok({ body: Buffer.concat(chunks), url: u.href }));
      res.on('error', no);
    });
    const timer = setTimeout(() => req.destroy(new Error('Waktu habis')), 9000);
    req.on('close', () => clearTimeout(timer));
    req.on('timeout', () => req.destroy(new Error('Waktu habis')));
    req.on('error', no);
  });
}

const tokenFor = host => {
  if (!process.env.ARCHIVE_SECRET) throw new Error('ARCHIVE_SECRET belum diatur di server');
  return 'kotakarsip-' + crypto.createHmac('sha256', process.env.ARCHIVE_SECRET).update(host).digest('hex').slice(0, 32);
};

const MEDIA = /\.(png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot)$/i;

async function archive(start, opt, fetcher = get) {
  const root = await fetcher(start, 2e6);
  const host = new URL(root.url).hostname;
  const files = new Map(), seen = new Map(), used = new Set(['index.html']), skipped = [];
  let total = root.body.length, count = 0;

  function nameFor(u) {
    const ext = (path.extname(u.pathname).match(/^\.[a-z0-9]{1,8}$/i) || ['.bin'])[0];
    let parts = u.pathname.split('/').map(s => s.replace(/[^\w.-]/g, '_')).filter(s => s && !/^\.+$/.test(s));
    if (!parts.length) parts = ['file' + ext];
    if (opt.flatten) parts = parts.slice(-1);
    if (opt.rename) parts[parts.length - 1] = 'aset-' + count + ext;
    let name = parts.join('/'), i = 1;
    while (used.has(name)) name = parts.slice(0, -1).concat(i++ + '-' + parts.at(-1)).join('/');
    used.add(name); return name;
  }
  async function add(ref, base) {
    let u; try { u = new URL(ref, base); } catch { return null; }
    if (u.protocol !== 'https:' || u.hostname !== host) return null;
    u.hash = '';
    if (opt.noMedia && MEDIA.test(u.pathname)) return '';
    if (seen.has(u.href)) return seen.get(u.href);
    if (count >= 60) { skipped.push(u.href); return null; }
    count++;
    const name = nameFor(u); seen.set(u.href, name);
    try {
      const r = await fetcher(u.href, 4e6 - total);
      total += r.body.length;
      let body = r.body;
      if (name.endsWith('.css'))
        body = Buffer.from(await rewrite(body.toString(), /(url\(\s*['"]?)([^'")]+)(['"]?\s*\))/g, r.url, path.dirname(name)));
      files.set(name, body); return name;
    } catch (e) { skipped.push(u.href + ' (' + e.message + ')'); seen.set(u.href, null); return null; }
  }
  async function rewrite(text, re, base, dir) {
    let out = '', last = 0;
    for (const m of text.matchAll(re)) {
      if (m[2].startsWith('data:') || m[2].startsWith('#')) continue;
      const n = await add(m[2], base);
      if (n === null) continue;
      out += text.slice(last, m.index) + m[1] + (n && path.relative(dir, n)) + m[3];
      last = m.index + m[0].length;
    }
    return out + text.slice(last);
  }
  // only assets; links to other pages (<a href>) are left as they are
  const html = await rewrite(root.body.toString(),
    /(<(?:script|img|source)\b[^>]*?\ssrc=["']|<link\b(?=[^>]*\brel=["'](?:stylesheet|icon|shortcut icon|preload|modulepreload)["'])[^>]*?\shref=["'])([^"']+)(["'])/gi,
    root.url, '.');
  files.set('index.html', Buffer.from(html));
  if (skipped.length) files.set('dilewati.txt', Buffer.from(skipped.join('\n')));
  return zip(files);
}

function zip(files) {
  const table = Array.from({ length: 256 }, (_, n) => { for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1; return n >>> 0; });
  const crc = b => { let c = ~0; for (const x of b) c = table[(c ^ x) & 255] ^ (c >>> 8); return ~c >>> 0; };
  const locals = [], central = []; let offset = 0;
  for (const [name, data] of files) {
    const n = Buffer.from(name), z = zlib.deflateRawSync(data), sum = crc(data);
    const h = Buffer.alloc(30);
    h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(20, 4); h.writeUInt16LE(0x800, 6); h.writeUInt16LE(8, 8); h.writeUInt16LE(33, 12);
    h.writeUInt32LE(sum, 14); h.writeUInt32LE(z.length, 18); h.writeUInt32LE(data.length, 22); h.writeUInt16LE(n.length, 26);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); h.copy(c, 6, 4, 30); c.writeUInt32LE(offset, 42);
    locals.push(h, n, z); central.push(c, n); offset += 30 + n.length + z.length;
  }
  const cd = Buffer.concat(central), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(files.size, 8); end.writeUInt16LE(files.size, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}
module.exports = { get, checkUrl, safeLookup, tokenFor, archive, blocked };
