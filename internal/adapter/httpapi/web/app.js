const $ = s => document.querySelector(s);

// All server data is inserted as text nodes, never as HTML.
function el(tag, cls, ...children) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  e.append(...children);
  return e;
}

async function api(path, options) {
  const res = await fetch('/api/monitors' + path, options);
  const body = res.status === 204 ? null : await res.json();
  if (!res.ok) throw new Error(body.error);
  return body;
}

function card(m, history) {
  const last = m.last_check;
  const status = last ? last.status : 'pending';
  const c = el('article', 'card',
    el('span', 'badge ' + status, status + (m.demo ? ' · demo' : '')),
    el('h2', '', m.name),
    el('div', 'url', m.url));
  if (last) {
    let line = `${last.latency_ms} ms`;
    if (last.http_status) line += ` · HTTP ${last.http_status}`;
    line += ` · ${new Date(last.checked_at).toLocaleTimeString()}`;
    c.append(el('div', 'meta', line));
    if (last.tls_expires_at) {
      const days = Math.floor((new Date(last.tls_expires_at) - Date.now()) / 864e5);
      c.append(el('div', days < 14 ? 'meta warn' : 'meta',
        days < 0 ? 'TLS certificate expired' : `TLS certificate expires in ${days} days`));
    }
    if (last.error) c.append(el('div', 'meta down', (last.error_kind && last.error_kind !== 'http_status' && last.error_kind !== 'blocked' ? last.error_kind.replaceAll('_', ' ') + ': ' : '') + last.error));
  }
  const max = Math.max(1, ...history.map(h => h.latency_ms));
  const bars = el('div', 'bars', ...history.slice().reverse().map(h => {
    const bar = el('i', h.status);
    bar.style.height = Math.max(8, 100 * h.latency_ms / max) + '%';
    bar.title = `${new Date(h.checked_at).toLocaleString()} · ${h.status} · ${h.latency_ms} ms`;
    return bar;
  }));
  bars.setAttribute('role', 'img');
  bars.setAttribute('aria-label', `${history.filter(h => h.status === 'up').length} of ${history.length} recent checks up`);
  c.append(bars);

  const actions = el('div', 'actions');
  const button = (label, fn) => {
    const b = el('button', '', label);
    b.onclick = () => act(async () => { b.disabled = true; try { await fn(); } finally { b.disabled = false; } });
    actions.append(b);
  };
  if (!m.demo) button('Check now', () => api(`/${m.id}/check`, {method: 'POST'}));
  button('Delete', async () => {
    if (confirm(`Delete "${m.name}" and its history?`)) await api(`/${m.id}`, {method: 'DELETE'});
  });
  c.append(actions);
  return c;
}

async function refresh() {
  const monitors = await api('');
  const histories = await Promise.all(monitors.map(m => api(`/${m.id}/history?limit=30`)));
  $('#list').replaceChildren(...(monitors.length
    ? monitors.map((m, i) => card(m, histories[i]))
    : [el('p', 'meta', 'No monitors yet. Add a public URL above.')]));
}

async function act(fn) {
  $('#msg').textContent = '';
  try { await fn(); await refresh(); } catch (e) { $('#msg').textContent = e.message; }
}

$('#add').onsubmit = e => {
  e.preventDefault();
  const f = e.target.elements;
  act(async () => {
    await api('', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({url: f.url.value, name: f.name.value, interval_seconds: Number(f.interval.value)})});
    e.target.reset();
  });
};

refresh().catch(e => { $('#msg').textContent = e.message; });
setInterval(() => refresh().catch(() => {}), 10000);
