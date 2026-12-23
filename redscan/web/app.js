'use strict';
// Everything shown here may be someone else's text (a file's name, a server's banner), so it only
// ever goes in as text, never as HTML.

const STATES = { bad: 'Danger', fix: 'Fix', look: 'Look', unknown: 'Unknown', info: 'Note', ok: 'Fine', never: 'Not yet' };
const SEVERITY = { critical: ['bad', 'Critical'], high: ['fix', 'High'], medium: ['look', 'Medium'], low: ['info', 'Low'], info: ['info', 'Note'] };
const VERDICT = { bad: "Don't trust it", fix: "Don't trust it", look: 'Be careful with it', unknown: 'Be careful with it', ok: 'Nothing suspicious found. That is no guarantee.' };
const LEAKS = { secret: ['bad', 'Secrets: replace these, then remove them'], hidden: ['look', 'Hidden in files: Clean a photo makes a copy without it'], personal: ['look', 'Personal: fine if you mean to share it'] };

const main = document.getElementById('main');
const nav = document.getElementById('nav');
const pages = {};        // what each page last showed, so that going back doesn't lose it
let tools = {}, browse = false, steps = [], places = [];

// The key comes after the #, which a browser never sends. It stays with this window only.
const given = new URLSearchParams(location.hash.slice(1)).get('key');
if (given) { sessionStorage.setItem('key', given); history.replaceState(null, '', '#/hub'); }

async function ask(what, about = {}) {
  let reply;
  try {
    reply = await fetch(`/api/${what}`, { method: 'POST', headers: { 'X-Redscan': sessionStorage.getItem('key') || '' }, body: JSON.stringify(about) });
  } catch { throw new Error('RedScan has stopped. Close this window and open it again.'); }
  const said = await reply.json();
  if (!reply.ok) throw new Error(said.error);
  return said;
}

function el(tag, attributes = {}, ...inside) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
    else if (value === true) node.setAttribute(name, '');
    else if (value !== false && value != null) node.setAttribute(name, value);
  }
  node.append(...inside.flat().filter((item) => item != null && item !== false && item !== ''));
  return node;
}
const say = (text) => { document.getElementById('status').textContent = text; };
const many = (count, word, words = `${word}s`) => `${count.toLocaleString()} ${count === 1 ? word : words}`;
const head = (title, about, ...buttons) => el('div', { class: 'head' }, el('div', {}, el('h1', { tabindex: -1 }, title), about && el('p', {}, about)), ...buttons);
const wrong = (error) => el('p', { class: 'note wrong', role: 'alert' }, String(error.message || error));

// --- Findings ------------------------------------------------------------------------

// The terminal writes "name: what it found". Here that is a line of its own, so it starts like one.
const line = (text) => (/^[a-z]+[ ,]/.test(text) ? text[0].toUpperCase() + text.slice(1) : text);

/** A button for something Windows does. What went wrong, if anything, takes its place. */
const act = (label, what, about) => el('button', { class: 'act', onclick: (event) => {
  const button = event.currentTarget;
  ask(what, about).then(() => say(`${label}: done`)).catch((error) => button.replaceWith(wrong(error)));
} }, label);

function item(check, more) {
  const place = places.findIndex((phrase) => (check.fix || '').includes(phrase));
  return el('li', {}, el('span', { class: `state ${check.state}` }, check.label || STATES[check.state] || check.state),
    el('div', {}, el('h3', {}, check.name), el('p', {}, line(check.said)), check.fix && el('p', { class: 'todo' }, check.fix), place >= 0 && act('Open settings', 'show', { place }), more && more(check)),
    check.go && el('button', { class: 'quiet', onclick: () => { location.hash = `#/${check.go}`; } }, 'Open'));
}

function findings(checks, more, verdict) {
  const order = Object.keys(STATES);
  const sorted = [...checks].sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state));
  const open = sorted.filter((check) => !['ok', 'info'].includes(check.state));
  const rest = sorted.filter((check) => ['ok', 'info'].includes(check.state));
  const count = (...states) => checks.filter((check) => states.includes(check.state)).length;
  const parts = [[count('bad', 'fix'), 'to fix'], [count('look', 'unknown'), 'to look at']].filter(([n]) => n).map(([n, what]) => `${n} ${what}`);
  const worst = open[0]?.state || 'ok';
  const sum = verdict ? VERDICT[worst] : parts.join(', ') || (checks.length ? 'Nothing wrong here' : 'Nothing found');
  say(sum);
  const calm = rest.some((check) => check.id) ? 'less urgent' : rest.some((check) => check.state === 'info') ? 'more, with nothing wrong' : rest.length === 1 ? 'that is fine' : 'that are fine';
  return el('section', {}, el('p', { class: `sum ${verdict ? worst : ''}` }, sum),
    open.length > 0 && el('ul', { class: 'list' }, open.map((check) => item(check, more))),
    rest.length > 0 && el('details', { open: verdict || open.length === 0 }, el('summary', {}, `${rest.length} ${calm}`), el('ul', { class: 'list' }, rest.map((check) => item(check, more)))));
}

function scan(data) {
  const hosts = data.hosts || [data];
  if (data.subnet) {
    say(many(hosts.length, 'device'));
    return el('section', {}, el('p', { class: 'sum' }, `${many(hosts.length, 'device')} answered on ${data.subnet}`),
      el('ul', { class: 'list' }, hosts.map((host) => el('li', {}, el('span', { class: 'state ok' }, 'On'), el('div', {}, el('h3', {}, host.ip), el('p', {}, host.name || 'no name')),
        el('button', { onclick: () => run(tools.scan, { target: host.ip }) }, 'Scan it')))));
  }
  return el('div', {}, hosts.map((host) => {
    const found = (host.findings || []).map((finding) => ({ state: SEVERITY[finding.severity][0], label: SEVERITY[finding.severity][1], rank: Object.keys(SEVERITY).indexOf(finding.severity),
      name: finding.title, said: `Port ${finding.port}: ${finding.detail}`, fix: finding.fix })).sort((a, b) => a.rank - b.rank);
    const open = host.open_ports || [];
    say(`${many(open.length, 'open port')}, ${many(found.length, 'finding')}`);
    return el('section', {}, el('h2', {}, host.target.hostname ? `${host.target.hostname} (${host.target.ip})` : host.target.ip),
      host.risk && el('div', { class: 'risk' }, el('strong', {}, `Risk ${host.risk.score} of 100`), el('progress', { max: 100, value: host.risk.score, 'aria-label': 'Risk score' })),
      found.length > 0 ? el('ul', { class: 'list' }, found.map((finding) => item(finding))) : el('p', { class: 'sum' }, open.length ? 'Nothing wrong with what is open' : 'No open ports among those it tried'),
      open.length > 0 && el('details', {}, el('summary', {}, many(open.length, 'open port')), el('table', {}, el('thead', {}, el('tr', {}, ['Port', 'Service', 'Version'].map((name) => el('th', { scope: 'col' }, name)))),
        el('tbody', {}, open.map((port) => el('tr', {}, el('td', {}, `${port.port}/${port.proto}`), el('td', {}, port.service || ''), el('td', {}, port.version || port.banner || '')))))));
  }), el('button', { onclick: (event) => ask('report').then((said) => { if (!said.opened) event.target.replaceWith('There is no report to open.'); }).catch((error) => event.target.replaceWith(wrong(error))) }, 'Open the full report'));
}

function ping(data) {
  const state = data.down ? 'bad' : data.received ? 'ok' : 'look';
  const sum = data.down ? 'It stopped answering' : data.received ? `It answers in ${data.avg_ms} ms` : 'No answer';
  const slowest = Math.max(...data.replies.map((one) => one.latency_ms || 0));
  const row = (one) => el('tr', {}, el('td', {}, one.seq), el('td', {}, one.latency_ms == null ? el('span', { class: 'look' }, one.error || 'no reply')
    : el('div', { class: 'reply' }, el('span', {}, `${one.latency_ms} ms`), el('progress', { max: slowest, value: one.latency_ms, 'aria-hidden': 'true' }))));
  return el('section', {}, el('p', { class: `sum ${state}` }, sum),
    el('p', {}, `${data.target.hostname ? `${data.target.hostname} is ${data.target.ip}. ` : ''}${data.received} of ${data.sent} came back, ${Math.round(data.loss_pct)}% lost.`,
      data.received > 0 && ` Fastest ${data.best_ms} ms, slowest ${data.worst_ms} ms${data.jitter_ms == null ? '' : `, jitter ${data.jitter_ms} ms`}.`, data.kind && ` Probably ${data.kind}.`),
    !data.received && el('p', { class: 'note' }, data.port ? 'Nothing there takes connections on that port, or a firewall is in the way.' : 'Many devices ignore pings, so it may still be on. Try again with a port it should have open.'),
    data.outages.length > 5 && el('p', { class: 'note' }, `It stopped answering ${data.outages.length} times. The last five:`),
    data.outages.slice(-5).map((one) => el('p', { class: 'note' }, `It stopped answering at ${one.at}${one.lasted == null ? '' : `, and was back after ${one.lasted} s`}.`)),
    el('table', {}, el('thead', {}, el('tr', {}, ['Ping', 'Time'].map((name) => el('th', { scope: 'col' }, name)))), el('tbody', {}, [...data.replies].reverse().map(row))));
}

function rename(check) {
  const mac = (check.said.match(/([0-9a-f]{2}:){5}[0-9a-f]{2}/) || [])[0];
  if (!mac) return null;
  const box = el('span', {}, el('button', { class: 'quiet', onclick: () => {
    const input = el('input', { type: 'text', 'aria-label': 'Name for this device', maxlength: 40 });
    const save = async (event) => {
      event.preventDefault();
      try { await ask('run', { tool: 'name', values: { mac, name: input.value } }); box.replaceChildren(`Now called ${input.value}`); } catch (error) { box.append(wrong(error)); }
    };
    box.replaceChildren(el('span', { class: 'row' }, input, ' ', el('button', { onclick: save }, 'Save name')));
    input.addEventListener('keydown', (event) => { if (event.key === 'Enter') save(event); });
    input.focus();
  } }, 'Name it'));
  return box;
}

function result(tool, { data, text }) {
  if (tool.name === 'password') {
    say(data.leaked ? 'Leaked' : 'Not in a known breach');
    return findings([data.leaked ? { state: 'bad', name: 'Leaked', said: `Seen ${data.leaked.toLocaleString()} times in breaches.`, fix: 'Change it everywhere you use it.' }
      : { state: 'ok', name: 'Not in any known breach', said: "That doesn't make it a strong one. Long and used in one place only is what counts." }]);
  }
  if (!data) return el('section', {}, el('pre', {}, text || 'It gave no answer.'));
  if (tool.name === 'scan') return scan(data);
  if (data.leaks) {
    const found = data.leaks.map((leak) => ({ state: LEAKS[leak.kind][0], name: leak.what, said: leak.where + (leak.times > 1 ? `, and ${leak.times - 1} more` : ''), kind: leak.kind }));
    say(many(found.length, 'thing') + ' found');
    return el('div', {}, el('p', { class: 'sum' }, `Looked at ${many(data.files, 'file')}${data.history ? ' and every commit' : ''}: ${found.length || 'nothing'} found`),
      Object.entries(LEAKS).map(([kind, [, title]]) => { const some = found.filter((leak) => leak.kind === kind); return some.length > 0 && el('section', {}, el('h2', {}, title), el('ul', { class: 'list' }, some.map((leak) => item(leak)))); }),
      data.unread.length > 0 && el('details', {}, el('summary', {}, `${data.unread.length} not fully read`), el('pre', {}, data.unread.map((one) => `${one.where}: ${one.why}`).join('\n'))));
  }
  const parts = [];
  if (data.folder) parts.push(el('p', { class: 'note' }, `The evidence is in ${data.folder}. Write down its code, ${data.seal}, somewhere else: it proves nothing was changed.`));
  if (data.address) parts.push(el('p', { class: 'note' }, `Your address is ${data.address}. On a VPN, at school or on a phone it isn't yours alone.`));
  const updates = tool.name === 'updates';
  if (updates && data.checks.some((check) => check.fix)) parts.push(el('p', { class: 'note' }, 'Update opens a terminal that shows what it does. Close the program first.'));
  const more = tool.name === 'devices' ? rename : updates ? (check) => check.id && act('Update', 'update', { id: check.id }) : data.talks ? (check) => { const to = data.talks[check.name] || []; return el('p', { class: 'muted' }, `Talks to ${to.slice(0, 4).join(', ')}${to.length > 4 ? ` and ${to.length - 4} more` : ''}`); } : null;
  // The button does what the command in the fix would.
  const checks = (data.checks || []).map((check) => (updates && check.fix ? { ...check, fix: '', id: check.fix.split(' ')[3] } : check));
  parts.push(findings(checks, more, ['link', 'mail', 'file'].includes(tool.name)));
  if (tool.name === 'logins') parts.push(el('p', { class: 'note' }, 'Now delete the exported file, and empty the bin: it holds every password as plain text.'));
  for (const [part, why] of Object.entries(data.failed || {})) parts.push(el('p', { class: 'note' }, `${part} couldn't be read: ${why}`));
  return el('div', {}, parts);
}

// --- Running -------------------------------------------------------------------------

const busy = (clock, stop) => el('div', { class: 'working' }, el('span', { class: 'spin' }), clock, el('button', { onclick: stop }, 'Stop'));

/** Runs one tool with a clock and a Stop button, and keeps its answer for when you come back. */
async function run(tool, values) {
  const page = pages[tool.name] ||= {};
  if (page.job) return;
  Object.assign(page, { values, job: crypto.randomUUID(), shown: null });
  const clock = el('span', {}, 'Working...'), since = Date.now();
  page.busy = busy(clock, () => { page.stopped = true; ask('stop', { job: page.job }); });
  const ticking = setInterval(() => { clock.textContent = `Working... ${Math.round((Date.now() - since) / 1000)} s`; }, 1000);
  say('Working');
  show();
  try {
    const answer = await ask('run', { tool: tool.name, values, job: page.job });
    page.shown = page.stopped ? el('p', { class: 'note' }, 'Stopped.') : (!answer.data && answer.code ? wrong(answer.text.replace(/^redscan: |^argument \S+: |\s*redscan \S*\s?--help lists.*$/g, '')) : result(tool, answer));
    if (tool.name === 'hub' && answer.data) page.data = answer.data;
    if (pages.hub.data?.areas.some((area) => area.name === tool.name)) pages.hub.old = true;
  } catch (error) { page.shown = wrong(error); }
  clearInterval(ticking);
  delete page.job; delete page.busy; delete page.stopped;
  // On another page, drawing it again would wipe what is being typed there.
  if (here() === tool.name) show(); else menu(here());
}

/** Pings until Stop, and shows each reply as it comes. */
async function pinging(tool, values) {
  const page = pages.ping ||= {}, job = crypto.randomUUID();
  if (page.job) return;
  const stop = () => { delete page.job; delete page.busy; if (here() === 'ping') show(); };
  Object.assign(page, { values, job, shown: null, busy: busy(el('span', {}, 'Pinging...'), stop) });
  show();
  try {
    for (let first = true, told; page.job === job; first = false) {
      const data = await ask('ping', first ? { values } : {});
      if (page.job !== job) return;
      page.shown?.remove();
      page.shown = ping(data);
      if (here() === 'ping') main.append(page.shown);
      const now = data.down ? 'It stopped answering' : data.received ? 'It answers' : 'No answer';
      if (now !== told) say(told = now);
    }
  } catch (error) { if (page.job === job) { page.shown = wrong(error); stop(); } }
}

// --- Pages ---------------------------------------------------------------------------

function field(one, page) {
  const id = `field-${one.name}`, value = page.values?.[one.name] ?? one.value;
  if (one.kind === 'check') return el('label', { class: 'tick' }, el('input', { type: 'checkbox', id, checked: value === true }), one.label);
  let input;
  if (one.kind === 'choice') input = el('select', { id }, one.choices.map(([key, label]) => el('option', { value: key, selected: key === value }, label)));
  else input = el('input', { type: one.kind === 'secret' ? 'password' : 'text', id, value: one.kind === 'secret' ? null : value, required: one.needed, spellcheck: 'false', autocomplete: 'off', 'aria-describedby': one.hint && `${id}-hint` });
  const pick = browse && ['file', 'folder'].includes(one.kind) && el('button', { type: 'button', onclick: async (event) => {
    event.target.disabled = true;
    try { const { path } = await ask('pick', { kind: one.kind }); if (path) input.value = path; } catch (error) { input.closest('form').append(wrong(error)); }
    event.target.disabled = false;
  } }, 'Browse...');
  return el('div', { class: 'field' }, el('label', { for: id }, one.label), el('div', { class: 'row' }, input, pick), one.hint && el('small', { id: `${id}-hint` }, one.hint));
}

function toolPage(tool) {
  const page = pages[tool.name] ||= {};
  const typed = () => Object.fromEntries(tool.fields.map((one) => { const input = document.getElementById(`field-${one.name}`); return [one.name, one.kind === 'check' ? input.checked : input.value]; }));
  const start = (event) => {
    event?.preventDefault();
    (tool.name === 'ping' ? pinging : run)(tool, typed());
  };
  const go = el('button', { class: 'main', type: tool.fields.length ? 'submit' : 'button', disabled: !!page.job, onclick: tool.fields.length ? null : start }, page.shown && !tool.fields.length ? 'Look again' : tool.button);
  return [head(tool.title, tool.about, !tool.fields.length && go),
    tool.name === 'hacked' && el('ol', { class: 'steps' }, steps.map((step) => el('li', {}, step))),
    tool.fields.length > 0 && el('form', { onsubmit: start, oninput: () => { page.values = typed(); } }, tool.fields.map((one) => field(one, page)), go),
    page.busy, page.shown];
}

/** The questions no program can answer. Each answer is kept as soon as it is given. */
function reviewPage(tool) {
  const page = pages.review ||= {};
  if (!page.data) {
    if (!page.shown) ask('review').then((said) => { page.data = said; }).catch((error) => { page.shown = wrong(error); }).finally(() => at === 'review' && show());
    return [head(tool.title, tool.about), page.shown];
  }
  const all = page.data.questions, left = all.filter((one) => one.due).length, wants = all.filter((one) => one.answer === 'no').length;
  const choose = (one, answer) => async () => {
    try { page.data = await ask('answer', { id: one.id, answer }); delete page.shown; pages.hub.old = true; } catch (error) { page.shown = wrong(error); }
    show();
    document.getElementById(`${one.id}-${answer}`)?.focus({ preventScroll: true });
  };
  const row = (one) => el('li', {}, el('fieldset', { class: 'question' }, el('legend', {}, one.ask),
    el('div', { class: 'answers' }, [['yes', 'Yes'], ['no', 'No'], ['skip', 'Not for me']].map(([answer, label]) => el('label', {},
      el('input', { type: 'radio', name: one.id, id: `${one.id}-${answer}`, checked: one.answer === answer, onchange: choose(one, answer) }), label))),
    one.answer === 'no' && el('p', { class: 'todo' }, `${line(one.why)}. ${one.how}`),
    one.answer && one.due && el('p', { class: 'muted' }, 'You answered this over half a year ago. Is it still true?')));
  const groups = [...new Set(all.map((one) => one.group))];
  const sum = left ? `${left} of ${all.length} to answer` : wants ? `${many(wants, 'thing')} to do` : 'All in order';
  say(sum);
  return [head(tool.title, tool.about), page.shown, el('p', { class: 'sum' }, sum),
    ...groups.map((group) => el('section', {}, el('h2', {}, group), el('ul', { class: 'list questions' }, all.filter((one) => one.group === group).map(row))))];
}

function hubPage() {
  const page = pages.hub ||= {}, data = page.data;
  const again = el('button', { class: 'main', disabled: !!page.job, onclick: () => run({ name: 'hub', fields: [] }, {}) }, 'Check again');
  if (!data) return [head('Checking this computer', 'It takes a few seconds, and changes nothing.'), page.busy, page.shown];
  const looks = data.areas.reduce((sum, area) => sum + Number((area.said.match(/(\d+) to look at/) || [0, 0])[1]), 0);
  const title = data.todo.length ? `${many(data.todo.length, 'thing')} to fix` : 'Nothing to fix';
  const about = `${looks ? `${looks} more to look at when you have time. ` : ''}Last checked ${data.when.slice(11)}.`;
  const area = (one) => el('li', {}, el('span', { class: `state ${one.state}` }, one.name === 'guard' ? (one.state === 'ok' ? 'On' : 'Off') : STATES[one.state]),
    el('div', {}, el('h3', {}, one.title), el('p', { class: 'muted' }, one.name === 'guard' ? 'Checks once a day by itself, and tells you only what is new.' : [one.said, one.when].filter(Boolean).join(', '))),
    one.name === 'guard' ? el('button', { class: 'switch', role: 'switch', 'aria-checked': String(one.state === 'ok'), 'aria-label': 'Daily watch', onclick: async (event) => {
      const button = event.currentTarget, on = one.state !== 'ok';
      button.disabled = true;
      try {
        const said = await ask('run', { tool: 'guard', values: { on } });
        if (said.code) throw new Error(said.text);
        one.state = on ? 'ok' : 'never';
        say(on ? 'Daily watch on' : 'Daily watch off');
        show();
      } catch (error) { button.disabled = false; button.closest('section').append(wrong(error)); }
    } }) : el('button', { onclick: () => { location.hash = `#/${one.name}`; } }, one.state === 'never' ? 'Check now' : 'Open'));
  return [head(title, about, again), page.busy,
    data.new.length > 0 && el('section', {}, el('h2', {}, `New since ${data.since}`), el('ul', { class: 'list' }, data.new.map((check) => item({ ...check, go: tools[check.part] && check.part })))),
    data.todo.length > 0 && el('section', {}, el('h2', {}, 'Fix first'), el('ul', { class: 'list' }, data.todo.map((check) => item({ ...check, go: tools[check.part] && check.part })))),
    el('section', {}, el('h2', {}, 'Where you stand'), el('ul', { class: 'list areas' }, data.areas.map(area)))];
}

function menu(current) {
  const link = (name, title, extra = {}, mark = null) => el('a', { href: `#/${name}`, 'aria-current': name === current && 'page', ...extra }, title, mark);
  const groups = new Map();
  for (const tool of Object.values(tools)) if (tool.group) groups.set(tool.group, [...(groups.get(tool.group) || []), tool]);
  const fix = pages.hub?.data?.todo.length;
  nav.replaceChildren(link('hub', 'Overview', {}, fix ? el('span', { class: 'count', 'aria-label': `${fix} to fix` }, fix) : null),
    ...[...groups].flatMap(([group, some]) => {
      const parts = some.filter((tool) => tool.part);
      return [el('h2', {}, group), ...some.filter((tool) => !tool.part).map((tool) => link(tool.name, tool.title)),
        ...(parts.length ? [el('details', { open: parts.some((tool) => tool.name === current) }, el('summary', {}, 'One at a time'), parts.map((tool) => link(tool.name, tool.title)))] : [])];
    }));
  document.getElementById('urgent').replaceChildren(link('hacked', tools.hacked.title));
}

let at = '';
const here = () => (tools[at] ? at : 'hub');
function show() {
  document.body.classList.remove('open');
  const name = location.hash.slice(2), tool = tools[name];
  const moved = at !== name, kept = main.scrollTop;
  at = name;
  menu(here());
  main.replaceChildren(...(name === 'review' ? reviewPage(tool) : tool ? toolPage(tool) : hubPage()).filter(Boolean));
  document.title = `${tool ? tool.title : 'Overview'} - RedScan`;
  main.scrollTop = moved ? 0 : kept;
  // What you looked at since would still say "Not yet" here.
  if (!tool && pages.hub.old) { pages.hub.old = false; run({ name: 'hub', fields: [] }, {}); }
  if (moved && tool?.auto && !pages[name].shown) run(tool, {});
  if (moved) ((name !== 'hacked' && main.querySelector('form input, form select')) || main.querySelector('h1')).focus({ preventScroll: true });
}

(async () => {
  try {
    const said = await ask('tools');
    tools = Object.fromEntries(said.tools.map((tool) => [tool.name, tool]));
    browse = said.browse;
    steps = said.steps;
    places = browse ? said.places : [];
    document.getElementById('version').textContent = `Version ${said.version}. Nothing leaves this computer unless a page says so.`;
    addEventListener('hashchange', show);
    const button = document.getElementById('menu');
    button.addEventListener('click', () => button.setAttribute('aria-expanded', String(document.body.classList.toggle('open'))));
    setInterval(() => ask('alive').catch(() => {}), 5000);
    show();
    run({ name: 'hub', fields: [] }, {});
  } catch (error) { main.replaceChildren(wrong(error)); }
})();
