// Everything stays in this browser: nothing is sent anywhere.
const V = {
  email: ['anton.identitaet@example.com'], first: ['Anton'], last: ['Beispiel'], full: ['Anton Beispiel'],
  firstB: ['Berta'], lastB: ['Probe'], addr: ['Musterweg 12'], street: ['Musterweg'], no: ['12'],
  zip: ['12345'], city: ['Teststadt'], phone: ['+4915112345678', '015112345678'], org: ['Muster GmbH'],
  country: ['Deutschland', 'Germany', 'DE'], holder: ['Anton Beispiel'], card: ['4111111111111111'],
  exp: ['12/30', '12/2030', '1230', '122030'], mm: ['12'], yyyy: ['2030'], cvv: ['123'],
};
const LOGINS = [['login1@example.com', 'Test-Passwort-1!'], ['login2@example.com', 'Test-Passwort-2!']];
const norm = s => s.trim().toLowerCase().replace(/[\s()-]/g, '');
const store = {
  get: () => { try { return JSON.parse(localStorage.getItem('results') || '{}'); } catch { return {}; } },
  set: r => { try { localStorage.setItem('results', JSON.stringify(r)); } catch { } },
};

async function totp(offset) {
  const bits = [...'JBSWY3DPEHPK3PXP'].map(c => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = new Uint8Array(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const msg = new DataView(new ArrayBuffer(8));
  msg.setUint32(4, Math.floor(Date.now() / 30000) + offset);
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', k, msg.buffer));
  const o = h[19] & 15;
  return String((((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1e6).padStart(6, '0');
}

async function judge(type, value, values) {
  if (type === 'none') return value ? 'falsch' : 'ok';
  if (!value) return 'leer';
  if (type === 'any') return 'ok';
  if (type === 'totp') return (await Promise.all([-1, 0, 1].map(totp))).includes(value.replace(/\s/g, '')) ? 'ok' : 'falsch';
  if (type === 'user') return LOGINS.some(l => l[0] === value) ? 'ok' : 'falsch';
  if (type === 'pass') {
    const user = values.user;
    return LOGINS.some(l => l[1] === value && (!user || l[0] === user)) ? 'ok' : 'falsch';
  }
  if (type === 'new') {
    if (LOGINS.some(l => l[1] === value)) return 'alt';
    return values.news.every(v => v === value) && value.length >= 8 ? 'ok' : 'falsch';
  }
  return V[type].some(v => norm(v) === norm(value)) ? 'ok' : 'falsch';
}

const NAMES = { ok: 'richtig', leer: 'leer', falsch: 'FALSCH', alt: 'altes Passwort', kein: 'kein Vorschlag' };
const el = (tag, text, cls) => { const e = document.createElement(tag); e.textContent = text; if (cls) e.className = cls; return e; };

function initCase() {
  // Android asks the password manager at most about 10 times per browser tab, then never again until the
  // tab is closed. Count the cases opened in this tab and warn before that limit is reached.
  let opened = 1;
  try { opened = Number(sessionStorage.getItem('opened') || 0) + 1; sessionStorage.setItem('opened', String(opened)); } catch { }
  if (opened > 3) {
    const warn = el('p', 'Bitte zuerst diesen Tab ganz schließen und die Seite neu öffnen: Android fragt die Passwort-App pro Tab nur etwa 10-mal.', 'falsch');
    document.querySelector('h1').after(warn);
  }
  document.querySelector('.case').addEventListener('submit', e => e.preventDefault());
  const next = document.getElementById('nextStep');
  const later = document.querySelectorAll('.step2');
  if (next) {
    // like real two-step logins: the password field only exists after "Weiter"
    const parent = later[0].parentNode;
    later.forEach(e => e.remove());
    next.addEventListener('click', () => {
      document.querySelector('.field').classList.add('hidden');
      next.classList.add('hidden');
      later.forEach(e => parent.insertBefore(e, next));
    });
  }
  document.getElementById('check').addEventListener('click', async () => {
    const noOffer = document.getElementById('noOffer').checked;
    const fields = CASE.f.map(([label, type, id]) => ({ label, type, value: document.getElementById(id).value }));
    const values = {
      user: (fields.find(f => f.type === 'user') || {}).value,
      news: fields.filter(f => f.type === 'new').map(f => f.value),
    };
    const rows = [];
    for (const f of fields) {
      let r = await judge(f.type, f.value, values);
      if (CASE.neg && noOffer) r = 'falsch';
      if (!CASE.neg && noOffer && r === 'leer') r = 'kein';
      rows.push([f.label, r, f.value]);
    }
    const all = store.get();
    // passwords are never stored, only the verdict
    all[CASE.id] = rows.map(([l, r, v], i) => [l, r, /pass|new|totp|cvv|card/.test(fields[i].type) ? '' : v]);
    store.set(all);
    const table = el('table', '');
    rows.forEach(([l, r, v], i) => {
      const tr = el('tr', '');
      tr.append(el('td', l), el('td', NAMES[r], r), el('td', fields[i].type === 'pass' || fields[i].type === 'new' ? (v ? '•••' : '') : v));
      table.append(tr);
    });
    document.getElementById('out').replaceChildren(table);
  });
}

function initIndex() {
  try { sessionStorage.removeItem('opened'); } catch { }
  const all = store.get();
  const sum = {};
  const lines = [];
  document.querySelectorAll('[data-case]').forEach(a => {
    const rows = all[a.dataset.case];
    if (!rows) { lines.push(`${a.textContent}: nicht getestet`); return; }
    rows.forEach(r => { sum[r[1]] = (sum[r[1]] || 0) + 1; });
    const worst = ['falsch', 'alt', 'kein', 'leer', 'ok'].find(k => rows.some(r => r[1] === k));
    const good = rows.filter(r => r[1] === 'ok').length;
    lines.push(`${a.textContent}: ` + rows.map(r => `${r[0]} = ${NAMES[r[1]]}${r[1] === 'falsch' && r[2] ? ` („${r[2]}“)` : ''}`).join('; '));
    a.after(' ', el('span', `${good}/${rows.length} richtig`, worst));
  });
  const head = Object.keys(sum).map(k => `${NAMES[k]}: ${sum[k]}`).join(', ') || 'noch nichts getestet';
  const text = `Autofill-Test\n${navigator.userAgent}\n${head}\n\n${lines.join('\n')}`;
  document.getElementById('sum').textContent = head;
  document.getElementById('report').textContent = text;
  document.getElementById('copy').addEventListener('click', async e => {
    try { await navigator.clipboard.writeText(text); e.target.textContent = 'Kopiert'; } catch { e.target.textContent = 'Bitte von Hand kopieren'; }
  });
  document.getElementById('reset').addEventListener('click', () => { store.set({}); location.reload(); });
}

if (typeof CASE === 'undefined') initIndex(); else initCase();
