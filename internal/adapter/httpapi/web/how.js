// Interactive explanation of one check. Static content: no requests are made.
const stages = [
  ['1. Trigger', 'The scheduler ticks every second and picks due monitors, longest-waiting first. "Check now" enters through the REST API.', 'adapter/httpapi, app.Service.Schedule'],
  ['2. Service', 'One check per monitor and a shared slot limit. Deleting a monitor or stopping the server cancels the check, and a cancelled check is not recorded.', 'app.Service (ports: Repository, Prober)'],
  ['3. Network guard', 'Only http/https on ports 80 and 443. Resolves DNS, refuses any non-public address and dials the address it validated. Runs again on every redirect.', 'adapter/netguard'],
  ['4. HTTP / TLS probe', 'One GET with a timeout, TLS 1.2 or later, at most 5 redirects, at most 64 KiB read. Failures get a kind such as timeout or tls_expired.', 'adapter/httpprobe'],
  ['5. History', 'The result is stored in SQLite, keeping the last 1000 per monitor. The dashboard reads it through the API.', 'adapter/sqlite'],
];
// failAt is the stage index that ends the check early; -1 runs them all.
const scenarios = [
  ['Healthy site', -1, 'Up. Status 200-399; latency and certificate expiry are saved.'],
  ['HTTP 503', 3, 'Down, kind http_status.'],
  ['Timeout', 3, 'Down, kind timeout. The deadline covers redirects too.'],
  ['Expired certificate', 3, 'Down, kind tls_expired. The expiry date is still shown.'],
  ['DNS points inside', 2, 'Blocked, kind blocked. No connection is opened; this is not counted as an outage.'],
];
const $ = s => document.querySelector(s);
let scenario = 0, stage = 0;

function button(label, pressed, cls, onclick) {
  const b = document.createElement('button');
  b.type = 'button';
  b.textContent = label;
  b.className = cls;
  b.setAttribute('aria-pressed', pressed);
  b.onclick = onclick;
  return b;
}

// History still runs after a failure: failed and blocked results are stored.
function state(i, failAt) {
  if (failAt < 0 || i < failAt || i === 4) return 'ok';
  return i === failAt ? 'fail' : 'skip';
}

function render(focus) {
  const [, failAt, outcome] = scenarios[scenario];
  $('#scenarios').replaceChildren(...scenarios.map(([name], i) =>
    button(name, i === scenario, '', () => { scenario = i; stage = Math.max(0, scenarios[i][1]); render(['#scenarios', i]); })));
  $('#outcome').textContent = outcome;
  $('#flow').replaceChildren(...stages.map(([name], i) => {
    const s = state(i, failAt);
    const li = document.createElement('li');
    li.append(button(name + { ok: '', fail: ' ✕ stops here', skip: ' (skipped)' }[s], i === stage, s,
      () => { stage = i; render(['#flow', i]); }));
    return li;
  }));
  const [name, text, code] = stages[stage];
  const title = document.createElement('h2'), body = document.createElement('p'), where = document.createElement('code');
  title.textContent = name;
  body.textContent = text;
  where.textContent = code;
  $('#detail').replaceChildren(title, body, where);
  if (focus) $(focus[0]).querySelectorAll('button')[focus[1]].focus(); // keep keyboard position
}
render();
