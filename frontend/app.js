const API = 'http://localhost:8080/api';
let authToken = null;
let userName = '';

const $ = id => document.getElementById(id);
const money = n => 'Rs. ' + Number(n).toLocaleString('en-PK', {
  minimumFractionDigits: 2,
  maximumFractionDigits: 2
});

function escapeHtml(val) {
  return String(val ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

async function api(path, method = 'GET', data = null) {
  const url = API + path;
  const headers = { 'Content-Type': 'application/json' };
  if (authToken) {
    headers.Authorization = 'Bearer ' + authToken;
  }

  const options = { method, headers };
  if (data) {
    options.body = JSON.stringify(data);
  }

  const r = await fetch(url, options);
  return r.json();
}

function message(el, text, error = false) {
  el.textContent = text;
  el.className = 'message' + (error ? ' error' : '');
}

async function refresh() {
  const b = await api('/balance');
  if (b.success) {
    $('balance').textContent = money(b.balance);
  }

  const h = await api('/history');
  if (h.success) {
    renderTransactions(h.transactions.slice(0, 4), 'recentList');
  }
}

function renderTransactions(items, target) {
  const box = $(target);
  if (!items || !items.length) {
    box.innerHTML = '<p class="muted">No transactions yet.</p>';
    return;
  }

  box.innerHTML = items.map(t => {
    const safeType = escapeHtml(String(t.type || '').replaceAll('_', ' '));
    const safeDate = escapeHtml(t.date);
    const safeNote = escapeHtml(t.note);
    const isCredit = String(t.type || '').includes('IN') || t.type === 'DEPOSIT';
    const sign = isCredit ? '+' : '−';
    const cls = isCredit ? 'positive' : 'negative';

    return `<div class="item">
      <div>
        <b>${safeType}</b>
        <small>${safeDate} · ${safeNote}</small>
      </div>
      <strong class="${cls}">${sign}${money(t.amount)}</strong>
    </div>`;
  }).join('');
}

$('loginForm').addEventListener('submit', async e => {
  e.preventDefault();
  message($('loginMsg'), 'Signing in...');

  try {
    const r = await api('/login', 'POST', {
      accountNumber: $('accountNumber').value.trim(),
      pin: $('pin').value.trim()
    });

    if (!r.success || !r.token) {
      message($('loginMsg'), r.message || 'Login failed', true);
      return;
    }

    authToken = r.token;
    userName = r.name || 'User';

    $('loginPanel').hidden = true;
    $('appPanel').hidden = false;
    $('userName').textContent = ', ' + userName;
    $('avatar').textContent = userName[0].toUpperCase();

    await refresh();
  } catch (err) {
    message($('loginMsg'), 'Server se connection nahi ho saka. Backend start karein.', true);
  }
});

function showPage(page) {
  document.querySelectorAll('.nav').forEach(b => {
    b.classList.toggle('active', b.dataset.page === page);
  });

  $('transactionForm').hidden = true;
  $('overviewContent').hidden = true;

  const titles = {
    overview: 'Account overview',
    deposit: 'Deposit cash',
    withdraw: 'Withdraw cash',
    transfer: 'Transfer money',
    history: 'Transaction history'
  };
  $('actionTitle').textContent = titles[page] || titles.overview;

  if (page === 'overview') {
    $('overviewContent').hidden = false;
    return;
  }

  if (page === 'history') {
    $('transactionForm').hidden = true;
    api('/history').then(r => {
      if (r.success) renderTransactions(r.transactions, 'recentList');
    });
    $('overviewContent').innerHTML = '<p class="muted">Your latest transactions are shown in the Recent Activity panel.</p>';
    $('overviewContent').hidden = false;
    return;
  }

  $('transactionForm').hidden = false;
  $('receiverLabel').hidden = page !== 'transfer';
  $('amountLabel').firstChild.textContent =
    page === 'deposit' ? 'Deposit amount (Rs.)' :
    page === 'withdraw' ? 'Withdrawal amount (Rs.)' :
    'Transfer amount (Rs.)';
  $('transactionForm').dataset.action = page;
  $('txMsg').textContent = '';
}

document.querySelectorAll('[data-page]').forEach(b => {
  b.addEventListener('click', () => showPage(b.dataset.page));
});

$('transactionForm').addEventListener('submit', async e => {
  e.preventDefault();
  const action = $('transactionForm').dataset.action;
  const payload = { amount: Number($('amount').value) };
  if (action === 'transfer') {
    payload.receiverAccount = $('receiver').value.trim();
  }

  try {
    const r = await api('/' + action, 'POST', payload);
    message($('txMsg'), r.message, !r.success);
    if (r.success) {
      $('amount').value = '';
      $('receiver').value = '';
      await refresh();
    }
  } catch (err) {
    message($('txMsg'), 'Server se connection nahi ho saka.', true);
  }
});

$('logout').addEventListener('click', () => {
  authToken = null;
  userName = '';
  $('appPanel').hidden = true;
  $('loginPanel').hidden = false;
  $('pin').value = '';
  $('loginMsg').textContent = '';
});