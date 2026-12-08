const express = require('express');
const crypto = require('node:crypto');
const path = require('node:path');
const { google } = require('googleapis');
const { neon } = require('@neondatabase/serverless');

const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));
const sql = process.env.DATABASE_URL ? neon(process.env.DATABASE_URL) : null;
const secret = process.env.SESSION_SECRET || '';
const appUrl = (process.env.APP_URL || '').replace(/\/$/, '');
const allowedEmail = (process.env.ALLOWED_EMAIL || '').toLowerCase();
const redirectUri = process.env.GOOGLE_REDIRECT_URI;
const scopes = ['https://www.googleapis.com/auth/gmail.readonly'];

function sign(value) {
  return crypto.createHmac('sha256', secret).update(value).digest('base64url');
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function cookies(req) {
  return Object.fromEntries((req.headers.cookie || '').split(';').filter(Boolean).map(v => {
    const i = v.indexOf('=');
    return [v.slice(0, i).trim(), decodeURIComponent(v.slice(i + 1).trim())];
  }));
}
function setCookie(res, name, value, maxAge) {
  res.append('Set-Cookie', name + '=' + encodeURIComponent(value) + '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=' + maxAge);
}
function clearCookie(res, name) {
  res.append('Set-Cookie', name + '=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0');
}
function makeSession(email) {
  const payload = Buffer.from(JSON.stringify({ email, exp: Date.now() + 7 * 86400000 })).toString('base64url');
  return payload + '.' + sign(payload);
}
function sessionEmail(req) {
  const token = cookies(req).mt_session || '';
  const [payload, signature] = token.split('.');
  if (!payload || !safeEqual(signature, sign(payload))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString());
    return data.exp > Date.now() && data.email === allowedEmail ? data.email : null;
  } catch { return null; }
}
function requireConfig(res) {
  if (!sql || !secret || secret.length < 32 || !process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET || !redirectUri || !allowedEmail) {
    res.status(503).json({ error: 'The app is not configured yet. Complete the Vercel environment variables in README.md.' });
    return false;
  }
  return true;
}
function requireSession(req, res, next) {
  if (!sessionEmail(req)) return res.status(401).json({ error: 'Please connect the authorized Gmail account.' });
  const origin = req.get('origin');
  if (origin && appUrl && origin !== appUrl) return res.status(403).json({ error: 'Cross-origin request blocked.' });
  next();
}
function oauthClient() {
  return new google.auth.OAuth2(process.env.GOOGLE_CLIENT_ID, process.env.GOOGLE_CLIENT_SECRET, redirectUri);
}
let initPromise;
async function initDb() {
  if (!sql) throw new Error('DATABASE_URL is missing.');
  if (!initPromise) initPromise = (async () => {
    await sql`CREATE TABLE IF NOT EXISTS contacts (
      thread_id TEXT PRIMARY KEY, email TEXT, name TEXT, subject TEXT, first_sent TIMESTAMPTZ,
      first_reply TIMESTAMPTZ, last_activity TIMESTAMPTZ, followups INTEGER DEFAULT 0,
      status TEXT DEFAULT 'Email Sent', work_order_at TIMESTAMPTZ, thread_url TEXT,
      last_direction TEXT, notes TEXT DEFAULT ''
    )`;
    await sql`CREATE TABLE IF NOT EXISTS activity (
      id TEXT PRIMARY KEY, thread_id TEXT REFERENCES contacts(thread_id) ON DELETE CASCADE,
      at TIMESTAMPTZ, direction TEXT, sender TEXT, subject TEXT, snippet TEXT
    )`;
    await sql`CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY, value JSONB NOT NULL
    )`;
  })();
  return initPromise;
}
function tokenKey() { return crypto.createHash('sha256').update(secret).digest(); }
function encryptTokens(tokens) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', tokenKey(), iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(tokens), 'utf8'), cipher.final()]);
  return { encrypted: true, iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), data: encrypted.toString('base64') };
}
function decryptTokens(record) {
  if (!record) return null;
  if (!record.encrypted) return record; // migrate older unencrypted records on next token refresh
  const decipher = crypto.createDecipheriv('aes-256-gcm', tokenKey(), Buffer.from(record.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(record.tag, 'base64'));
  return JSON.parse(Buffer.concat([decipher.update(Buffer.from(record.data, 'base64')), decipher.final()]).toString('utf8'));
}
async function loadTokens(email) {
  await initDb();
  const rows = await sql`SELECT value FROM settings WHERE key = ${'tokens:' + email}`;
  return decryptTokens(rows[0]?.value || null);
}
async function saveTokens(email, tokens) {
  await initDb();
  await sql`INSERT INTO settings(key,value) VALUES(${'tokens:' + email},${JSON.stringify(encryptTokens(tokens))}::jsonb)
    ON CONFLICT(key) DO UPDATE SET value = EXCLUDED.value`;
}
async function gmailFor(email) {
  const tokens = await loadTokens(email);
  if (!tokens) return null;
  const auth = oauthClient();
  auth.setCredentials(tokens);
  auth.on('tokens', updated => {
    saveTokens(email, { ...tokens, ...updated }).catch(() => {});
  });
  return google.gmail({ version: 'v1', auth });
}
const statuses = ['Email Sent','Email Seen','Email Responded','Followed Up','Called','Onboarded','Followed up for work order','Received Work order'];

app.get('/auth/google', (req, res) => {
  if (!requireConfig(res)) return;
  const state = crypto.randomBytes(24).toString('hex');
  setCookie(res, 'mt_oauth_state', state + '.' + sign(state), 600);
  const url = oauthClient().generateAuthUrl({
    access_type: 'offline', prompt: 'consent', state,
    scope: scopes, include_granted_scopes: true
  });
  res.redirect(url);
});
app.get('/auth/google/callback', async (req, res) => {
  try {
    if (!requireConfig(res)) return;
    const stateCookie = cookies(req).mt_oauth_state || '';
    const [state, signature] = stateCookie.split('.');
    clearCookie(res, 'mt_oauth_state');
    if (!state || !safeEqual(signature, sign(state)) || !safeEqual(state, req.query.state)) return res.status(400).send('OAuth state check failed. Please try connecting again.');
    const { tokens } = await oauthClient().getToken(req.query.code);
    const auth = oauthClient();
    auth.setCredentials(tokens);
    const profile = await google.gmail({ version: 'v1', auth }).users.getProfile({ userId: 'me' });
    const email = (profile.data.emailAddress || '').toLowerCase();
    if (!email || email !== allowedEmail) return res.status(403).send('This Google account is not authorized for this MailTrack workspace.');
    await saveTokens(email, tokens);
    setCookie(res, 'mt_session', makeSession(email), 7 * 86400);
    res.redirect((appUrl || '') + '/?connected=1');
  } catch (e) {
    res.status(500).send('Gmail authorization failed. Check the OAuth configuration and try again.');
  }
});

app.get('/api/status', async (req, res) => {
  if (!requireConfig(res)) return;
  const email = sessionEmail(req);
  if (!email) return res.json({ connected: false, authenticated: false, readOnly: true });
  const tokens = await loadTokens(email);
  res.json({ connected: !!tokens, authenticated: true, email, readOnly: true });
});
app.use('/api', requireSession);
app.post('/api/disconnect', async (req, res) => {
  await initDb();
  await sql`DELETE FROM settings WHERE key = ${'tokens:' + sessionEmail(req)}`;
  clearCookie(res, 'mt_session');
  res.json({ ok: true });
});
app.get('/api/contacts', async (req, res) => {
  await initDb();
  const rows = await sql`SELECT * FROM contacts ORDER BY COALESCE(last_activity,first_sent) DESC NULLS LAST`;
  const q = String(req.query.q || '').toLowerCase();
  const status = String(req.query.status || '');
  res.json(rows.filter(x => (!status || x.status === status) && (!q || [x.name,x.email,x.subject].join(' ').toLowerCase().includes(q))));
});
app.get('/api/activity/:threadId', async (req, res) => {
  await initDb();
  const rows = await sql`SELECT * FROM activity WHERE thread_id = ${req.params.threadId} ORDER BY at ASC`;
  res.json(rows);
});
app.patch('/api/contacts/:id', async (req, res) => {
  await initDb();
  const { status, notes, work_order_at } = req.body || {};
  if (status !== undefined && !statuses.includes(status)) return res.status(400).json({ error: 'Invalid status.' });
  const current = await sql`SELECT * FROM contacts WHERE thread_id = ${req.params.id}`;
  if (!current.length) return res.sendStatus(404);
  await sql`UPDATE contacts SET status = ${status ?? current[0].status},
    notes = ${notes === undefined ? current[0].notes : String(notes).slice(0,10000)},
    work_order_at = ${work_order_at === undefined ? current[0].work_order_at : work_order_at}
    WHERE thread_id = ${req.params.id}`;
  res.json({ ok: true });
});
app.post('/api/sync', async (req, res) => {
  try {
    const email = sessionEmail(req);
    const gmail = await gmailFor(email);
    if (!gmail) return res.status(401).json({ error: 'Connect Gmail first.' });
    const profile = email;
    const list = await gmail.users.threads.list({ userId: 'me', q: 'in:anywhere newer_than:365d', maxResults: 100 });
    let count = 0;
    for (const item of list.data.threads || []) {
      const thread = (await gmail.users.threads.get({ userId: 'me', id: item.id, format: 'full' })).data;
      const messages = (thread.messages || []).map(m => {
        const headers = m.payload?.headers || [];
        const get = n => (headers.find(h => h.name.toLowerCase() === n.toLowerCase()) || {}).value || '';
        const from = get('From'), to = get('To');
        const sender = (from.match(/<([^>]+)>/) || [,from])[1].trim().toLowerCase();
        return { id:m.id, from, to, sender, date:new Date(Number(m.internalDate)), direction:sender === profile ? 'Sent' : 'Received', subject:get('Subject'), snippet:m.snippet || '' };
      }).sort((a,b) => a.date - b.date);
      if (!messages.length) continue;
      const sent = messages.filter(m => m.direction === 'Sent');
      const received = messages.filter(m => m.direction === 'Received');
      const firstSent = sent[0];
      const firstReply = firstSent && received.find(m => m.date >= firstSent.date);
      const last = messages[messages.length - 1];
      const contact = received[0] || last;
      const emailAddress = contact.direction === 'Sent' ? ((contact.to.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i) || [])[0] || contact.to) : contact.sender;
      const displayName = (contact.from.match(/^"?([^"<]+)"?\s*</) || [])[1] || emailAddress;
      const prior = await sql`SELECT status,notes,work_order_at FROM contacts WHERE thread_id = ${item.id}`;
      const old = prior[0];
      const protectedStatuses = ['Called','Onboarded','Followed up for work order','Received Work order'];
      const nextStatus = old && (protectedStatuses.includes(old.status) || old.status === 'Email Seen' || old.status === 'Followed Up')
        ? old.status : (received.length ? 'Email Responded' : (old?.status || 'Email Sent'));
      const threadUrl = 'https://mail.google.com/mail/u/0/#all/' + item.id;
      await sql`INSERT INTO contacts(thread_id,email,name,subject,first_sent,first_reply,last_activity,followups,status,work_order_at,thread_url,last_direction,notes)
        VALUES(${item.id},${emailAddress},${displayName},${last.subject},${firstSent?.date || null},${firstReply?.date || null},${last.date},${Math.max(0,sent.length-1)},${nextStatus},${old?.work_order_at || null},${threadUrl},${last.direction},${old?.notes || ''})
        ON CONFLICT(thread_id) DO UPDATE SET email=EXCLUDED.email,name=EXCLUDED.name,subject=EXCLUDED.subject,
        first_sent=EXCLUDED.first_sent,first_reply=EXCLUDED.first_reply,last_activity=EXCLUDED.last_activity,
        followups=EXCLUDED.followups,status=EXCLUDED.status,thread_url=EXCLUDED.thread_url,last_direction=EXCLUDED.last_direction`;
      for (const m of messages) {
        await sql`INSERT INTO activity(id,thread_id,at,direction,sender,subject,snippet)
          VALUES(${m.id},${item.id},${m.date},${m.direction},${m.direction === 'Sent' ? m.to : m.from},${m.subject},${m.snippet})
          ON CONFLICT(id) DO NOTHING`;
      }
      count++;
    }
    res.json({ ok:true, synced:count });
  } catch (e) {
    console.error('MailTrack sync error:', e.message);
    res.status(500).json({ error: 'Gmail sync failed. Check the Vercel function logs and Google OAuth settings.' });
  }
});
app.get('/api/metrics', async (req, res) => {
  await initDb();
  const rows = await sql`SELECT * FROM contacts`;
  const responded = rows.filter(x => x.first_reply).length;
  const durations = rows.filter(x => x.first_sent && x.first_reply).map(x => (new Date(x.first_reply) - new Date(x.first_sent)) / 3600000);
  res.json({ total:rows.length, responses:responded, pending:rows.filter(x => ['Email Sent','Followed Up'].includes(x.status)).length,
    workOrders:rows.filter(x => x.status === 'Received Work order').length,
    avgResponse:durations.length ? durations.reduce((a,b)=>a+b,0)/durations.length : null });
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
module.exports = app;
