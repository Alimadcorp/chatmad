import fs from 'fs';
import path from 'path';

const seen = new Set();

const fmt = (b) => b < 1024 ? `${b} B` : `${(b / 1024).toFixed(2)} KB`;

const refs = (txt) => [...txt.matchAll(/(?:src=|href=|url\(|import\s+(?:.*from\s+)?|import\()\s*["']([^"'()#?]+)["']/gi)].map((m) => m[1]);

const toPath = (base, ref) => ref.startsWith('/') ? path.join(process.cwd(), ref) : path.resolve(path.dirname(base), ref);

const crawl = (f, pad = '') => {
  if (/^(https?:|\/\/|data:|mailto:|tel:|#)/i.test(f)) return;
  const p = path.resolve(f);
  if (!fs.existsSync(p) || !fs.statSync(p).isFile()) return;
  const dup = seen.has(p);
  seen.add(p);
  console.log(`${pad}└─ ${path.basename(p)} (${fmt(fs.statSync(p).size)})${dup ? ' *' : ''}`);
  if (!dup && /\.(html|css|m?js)$/i.test(p)) refs(fs.readFileSync(p, 'utf8')).forEach((r) => crawl(toPath(p, r), pad + '   '));
};

crawl('index.html');

const total = [...seen].reduce((sum, f) => sum + fs.statSync(f).size, 0);
console.log(`\n${seen.size} unique files | ${fmt(total)} (${total} B)`);
