// Hartwell & Vane online banking — customer site
(() => {
  'use strict';
  const view = document.getElementById('view');
  const nav = document.getElementById('nav');
  const store = { get token() { return sessionStorage.getItem('hv_token'); }, set token(v) { v ? sessionStorage.setItem('hv_token', v) : sessionStorage.removeItem('hv_token'); } };
  const money = (n) => Number(n).toLocaleString('en-GB', { style: 'currency', currency: 'GBP' });

  function h(tag, attrs = {}, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'class') el.className = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v);
    }
    for (const kid of kids.flat()) el.append(kid instanceof Node ? kid : document.createTextNode(kid ?? ''));
    return el;
  }

  async function call(method, path, body) {
    const headers = { 'Content-Type': 'application/json' };
    if (store.token) headers.Authorization = 'Bearer ' + store.token;
    const res = await fetch(window.API_BASE + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && store.token) { store.token = null; go('/login'); }
    if (!res.ok) throw new Error(data.error || 'Request failed (' + res.status + ')');
    return data;
  }
  const get = (p) => call('GET', p);
  const post = (p, b) => call('POST', p, b);
  const patch = (p, b) => call('PATCH', p, b);

  const note = (el, text, kind) => { el.className = 'msg ' + (kind || ''); el.textContent = text; };
  const field = (label, name, type = 'text', extra = {}) =>
    [h('label', { for: name }, label), h('input', { id: name, name, type, ...extra })];

  function renderNav() {
    nav.replaceChildren();
    const links = store.token
      ? [['/', 'Accounts'], ['/transfer', 'Pay'], ['/payees', 'Payees'], ['/offers', 'Offers'], ['/profile', 'Profile']]
      : [['/login', 'Sign in'], ['/register', 'Open an account']];
    links.forEach(([href, text]) => nav.append(h('a', { href, class: location.pathname === href ? 'on' : '' }, text)));
    if (store.token) nav.append(h('button', { onclick: () => { store.token = null; go('/login'); } }, 'Sign out'));
  }

  const views = {
    async login() {
      const out = h('div', { role: 'status' });
      const form = h('form', { onsubmit: async (e) => {
        e.preventDefault();
        try {
          const r = await post('/api/v1/auth/login', { username: form.username.value, password: form.password.value });
          store.token = r.token; go('/');
        } catch (err) { note(out, err.message, 'err'); }
      } }, field('Username', 'username', 'text', { autocomplete: 'username' }), field('Password', 'password', 'password', { autocomplete: 'current-password' }),
        h('button', { class: 'btn', type: 'submit' }, 'Sign in'), out);
      return h('section', { class: 'split' },
        h('div', {}, h('div', { class: 'eyebrow' }, 'Private banking since 1887'), h('h1', {}, 'Wealth, held with discretion.'),
          h('p', { class: 'lede' }, 'Sign in to review your accounts, settle payments and manage your relationship with the branch.')),
        h('div', { class: 'panel' }, h('h2', {}, 'Sign in'), form));
    },

    async register() {
      const out = h('div', { role: 'status' });
      const form = h('form', { onsubmit: async (e) => {
        e.preventDefault();
        try {
          await post('/api/v1/auth/register', { username: form.username.value, password: form.password.value, display_name: form.display_name.value });
          go('/login');
        } catch (err) { note(out, err.message, 'err'); }
      } }, field('Name on account', 'display_name'), field('Username', 'username'), field('Password (8+ characters)', 'password', 'password'),
        h('button', { class: 'btn', type: 'submit' }, 'Open account'), out);
      return h('section', { class: 'split' },
        h('div', {}, h('div', { class: 'eyebrow' }, 'New clients'), h('h1', {}, 'Open an account in minutes.'),
          h('p', { class: 'lede' }, 'A current account opens with a GBP 500.00 introductory balance.')),
        h('div', { class: 'panel' }, h('h2', {}, 'Your details'), form));
    },

    async home() {
      const [me, accounts] = await Promise.all([get('/api/v1/me'), get('/api/v1/accounts')]);
      return h('section', { class: 'split' },
        h('div', {}, h('div', { class: 'eyebrow' }, 'Good day'), h('h1', {}, me.display_name || me.username),
          h('p', { class: 'lede' }, 'Your relationship at a glance. Select an account for its statement.')),
        h('div', { class: 'panel dark' }, h('h2', {}, 'Accounts'),
          accounts.map((a) => h('div', { class: 'acct' },
            h('div', {}, h('small', {}, a.kind + ' account'), h('a', { href: '/statement/' + a.id, style: 'color:inherit' }, a.label), h('div', { class: 'mono' }, a.number)),
            h('div', { class: 'num' }, money(a.balance))))));
    },

    async statement(id) {
      const s = await get(`/api/v1/accounts/${id}/statement`);
      const rows = s.entries.map((t) => h('tr', {},
        h('td', {}, '#' + t.id), h('td', {}, new Date(t.created_at).toLocaleDateString('en-GB')),
        h('td', {}, t.from_label + ' → ' + t.to_label, h('div', { class: 'mono' }, t.memo)), h('td', { class: 'amt' }, money(t.amount)), h('td', {}, t.status)));
      return h('section', {}, h('div', { class: 'eyebrow' }, 'Statement · ' + s.account.number), h('h1', {}, s.account.label),
        h('p', { class: 'lede' }, 'Branch ' + s.account.branch_code + ' · ' + s.account.kind + ' account'),
        h('div', { class: 'panel' }, h('table', {}, h('thead', {}, h('tr', {}, ['Ref', 'Date', 'Details', 'Amount', 'Status'].map((c) => h('th', {}, c)))), h('tbody', {}, rows))));
    },

    async transfer() {
      const accounts = await get('/api/v1/accounts');
      const out = h('div', { role: 'status' });
      const sel = h('select', { id: 'from', name: 'from' }, accounts.map((a) => h('option', { value: a.id }, `${a.label} · ${money(a.balance)}`)));
      const form = h('form', { onsubmit: async (e) => {
        e.preventDefault();
        try {
          const r = await post('/api/v1/transfers', { from: sel.value, to_number: form.to_number.value, amount: Number(form.amount.value), memo: form.memo.value });
          note(out, 'Payment instructed. Reference ' + r.reference + ' (' + r.status + ').', 'ok');
        } catch (err) { note(out, err.message, 'err'); }
      } }, h('label', { for: 'from' }, 'From'), sel, field('Payee account number', 'to_number'),
        h('div', { class: 'row' }, h('div', {}, field('Amount (GBP)', 'amount', 'number', { step: '0.01' })), h('div', {}, field('Reference', 'memo', 'text', { maxlength: '160' }))),
        h('button', { class: 'btn', type: 'submit' }, 'Send payment'), out);
      return h('section', { class: 'split' }, h('div', {}, h('div', { class: 'eyebrow' }, 'Payments'), h('h1', {}, 'Send money.'),
        h('p', { class: 'lede' }, 'Payments post overnight after branch reconciliation.')), h('div', { class: 'panel' }, form));
    },

    async payees() {
      const out = h('div', { role: 'status' }); const list = h('div', { class: 'offers' });
      const form = h('form', { onsubmit: async (e) => {
        e.preventDefault(); list.replaceChildren();
        try {
          const r = await get('/api/v1/beneficiaries/search?q=' + encodeURIComponent(form.q.value));
          out.className = ''; out.textContent = '';
          if (!r.length) note(out, 'No matching payees.');
          r.forEach((p) => list.append(h('div', { class: 'offer' }, h('span', {}, p.label), h('a', { href: '/statement/' + p.id }, 'View'))));
        } catch (err) { note(out, err.message, 'err'); }
      } }, field('Search payees by name', 'q'), h('button', { class: 'btn', type: 'submit' }, 'Search'), out, list);
      return h('section', { class: 'split' }, h('div', {}, h('div', { class: 'eyebrow' }, 'Payees'), h('h1', {}, 'Find a payee.')), h('div', { class: 'panel' }, form));
    },

    async offers() {
      const promos = await (await fetch(window.API_BASE + '/api/v1/promotions')).json();
      const accounts = await get('/api/v1/accounts'); const out = h('div', { role: 'status' });
      const codeInput = h('input', { id: 'code', name: 'code' });
      const form = h('form', { onsubmit: async (e) => {
        e.preventDefault();
        try { const r = await post('/api/v1/vouchers/redeem', { code: codeInput.value, account: accounts[0].id }); note(out, 'Credited ' + money(r.credited), 'ok'); }
        catch (err) { note(out, err.message, 'err'); }
      } }, h('label', { for: 'code' }, 'Offer code'), codeInput, h('button', { class: 'btn', type: 'submit' }, 'Redeem'), out);
      return h('section', { class: 'split' }, h('div', {}, h('div', { class: 'eyebrow' }, 'Offers'), h('h1', {}, 'Current offers.'),
        h('div', { class: 'offers' }, promos.map((p) => h('div', { class: 'offer' }, h('div', {}, h('strong', {}, p.title), h('div', {}, p.note)), h('span', { class: 'mono' }, p.code))))),
        h('div', { class: 'panel' }, h('h2', {}, 'Redeem a code'), form));
    },

    async profile() {
      const me = await get('/api/v1/me'); const out = h('div', { role: 'status' });
      const form = h('form', { onsubmit: async (e) => {
        e.preventDefault();
        try { await patch('/api/v1/profile', { display_name: form.display_name.value, email: form.email.value, phone: form.phone.value }); note(out, 'Details updated.', 'ok'); }
        catch (err) { note(out, err.message, 'err'); }
      } }, field('Display name', 'display_name', 'text', { value: me.display_name || '' }), field('Email', 'email', 'email', { value: me.email || '' }),
        field('Phone', 'phone', 'tel', { value: me.phone || '' }), h('button', { class: 'btn', type: 'submit' }, 'Save'), out);
      return h('section', { class: 'split' }, h('div', {}, h('div', { class: 'eyebrow' }, 'Profile'), h('h1', {}, me.username),
        h('p', { class: 'lede' }, 'Daily payment limit: ' + money(me.daily_limit) + '.')), h('div', { class: 'panel' }, form));
    },
  };

  function go(path) {
    if (path !== location.pathname) history.pushState({}, '', path);
    route();
  }

  async function route() {
    const [, name = '', arg] = location.pathname.split('/');
    const guest = ['login', 'register'].includes(name);
    if (!store.token && !guest) { go('/login'); return; }
    renderNav();
    const fn = { '': 'home', statement: 'statement' }[name] || name;
    try {
      const node = await (views[fn] || views.home)(arg);
      view.replaceChildren(node);
    } catch (err) {
      view.replaceChildren(h('div', { class: 'msg err' }, err.message));
    }
    view.focus();
  }
  window.addEventListener('popstate', route);
  // Same-origin link clicks use the History API so URLs are real paths.
  document.addEventListener('click', (e) => {
    const a = e.target.closest('a[href^="/"]');
    if (!a || a.target || e.metaKey || e.ctrlKey || e.shiftKey || a.getAttribute('href').startsWith('/static/')) return;
    e.preventDefault();
    go(a.getAttribute('href'));
  });
  route();
})();
//# sourceMappingURL=app.js.map
