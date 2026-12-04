// Single-password gate for a static site on Vercel (Routing Middleware).
// The password lives only in the project's SITE_PASSWORD environment variable.
// Optional: GATE_TITLE (shown on the sign-in page).
import { next } from '@vercel/functions';

const COOKIE = 'orpheus_gate';
const GATE_PATH = '/__gate';
const MAX_AGE = 60 * 60 * 24 * 30; // 30 days

export const config = { matcher: '/:path*' };

async function tokenFor(password) {
  const bytes = new TextEncoder().encode(`orpheus-gate-v1:${password}`);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function sameText(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function readCookie(request, name) {
  const header = request.headers.get('cookie') || '';
  for (const part of header.split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key === name) return rest.join('=');
  }
  return '';
}

function safeReturnPath(value) {
  return typeof value === 'string' && value.startsWith('/') && !value.startsWith('//') ? value : '/';
}

function escapeHtml(text) {
  return text.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

function signInPage(returnPath, failed) {
  const title = escapeHtml(process.env.GATE_TITLE || 'Private preview');
  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>${title}</title><style>
:root{color-scheme:dark}*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(1200px 600px at 50% -10%,#2a2112 0%,#0c0b09 60%);color:#efe7d6;font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;padding:24px}
form{width:100%;max-width:360px;border:1px solid #3a3122;border-radius:16px;padding:32px;background:rgba(20,18,14,.85)}
.mark{letter-spacing:.32em;font-size:12px;color:#b89a52;margin:0 0 24px}
h1{font-size:22px;font-weight:600;margin:0 0 8px}p{margin:0 0 24px;color:#a99f8b;font-size:14px}
label{display:block;font-size:13px;color:#cbbfa8;margin-bottom:8px}
input{width:100%;padding:12px 14px;border-radius:10px;border:1px solid #4a3f2c;background:#14120e;color:#efe7d6;font-size:16px}
input:focus,button:focus{outline:2px solid #d4b062;outline-offset:2px}
button{margin-top:16px;width:100%;padding:12px;border:0;border-radius:10px;background:#c9a44c;color:#16120a;font-weight:600;font-size:16px;cursor:pointer}
.err{color:#f0a48c;font-size:14px;margin:12px 0 0}
</style></head><body><form method="post" action="${GATE_PATH}">
<div class="mark">ORPHEUS</div><h1>${title}</h1><p>Enter the password you were given.</p>
<label for="pw">Password</label><input id="pw" name="password" type="password" autocomplete="current-password" required autofocus>
<input type="hidden" name="next" value="${escapeHtml(returnPath)}">
<button type="submit">Open</button>${failed ? '<p class="err" role="alert">That password did not match.</p>' : ''}
</form></body></html>`;
  return new Response(html, {
    status: 401,
    headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-robots-tag': 'noindex, nofollow' },
  });
}

export default async function middleware(request) {
  const password = process.env.SITE_PASSWORD;
  if (!password) return new Response('Site is not configured.', { status: 503 });

  const expected = await tokenFor(password);
  const url = new URL(request.url);

  if (url.pathname === GATE_PATH && request.method === 'POST') {
    const form = await request.formData();
    const returnPath = safeReturnPath(form.get('next'));
    const given = String(form.get('password') || '');
    if (!sameText(await tokenFor(given), expected)) return signInPage(returnPath, true);
    return new Response(null, {
      status: 303,
      headers: {
        location: returnPath,
        'set-cookie': `${COOKIE}=${expected}; Path=/; Max-Age=${MAX_AGE}; HttpOnly; Secure; SameSite=Lax`,
        'cache-control': 'no-store',
      },
    });
  }

  if (sameText(readCookie(request, COOKIE), expected)) return next();
  return signInPage(url.pathname + url.search, false);
}
