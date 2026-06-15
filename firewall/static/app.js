const rulesBody = document.getElementById('rulesBody');
const logBody = document.getElementById('logBody');
const ruleModal = document.getElementById('ruleModal');
const ruleForm = document.getElementById('ruleForm');
const ruleModalTitle = document.getElementById('ruleModalTitle');

let rulesCache = [];

// ---------- Helpers ----------------------------------------------------

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(err.error || 'request failed');
  }
  return res.json();
}

function actionTag(action) {
  const cls = action === 'allow' ? 'allow' : 'deny';
  const label = action === 'allow' ? '允许' : '拒绝';
  return `<span class="action-tag ${cls}">${label}</span>`;
}

// ---------- Rules --------------------------------------------------------

async function loadRules() {
  const data = await api('/api/rules');
  rulesCache = data.rules;
  document.getElementById('defaultAction').value = data.default_action;
  renderRules();
}

function renderRules() {
  rulesBody.innerHTML = '';
  rulesCache.forEach((rule, idx) => {
    const tr = document.createElement('tr');
    if (!rule.enabled) tr.classList.add('disabled');
    tr.innerHTML = `
      <td>
        <div class="reorder-btns">
          <button data-action="up" ${idx === 0 ? 'disabled' : ''}>▲</button>
          <button data-action="down" ${idx === rulesCache.length - 1 ? 'disabled' : ''}>▼</button>
        </div>
      </td>
      <td>${escapeHtml(rule.name)}</td>
      <td>${actionTag(rule.action)}</td>
      <td>${rule.protocol}</td>
      <td>${escapeHtml(rule.src)}</td>
      <td>${escapeHtml(String(rule.dst_port))}</td>
      <td><input type="checkbox" data-action="toggle" ${rule.enabled ? 'checked' : ''}></td>
      <td class="row-actions">
        <button class="btn ghost small" data-action="edit">编辑</button>
        <button class="btn danger small" data-action="delete">删除</button>
      </td>
    `;
    tr.querySelector('[data-action="up"]').addEventListener('click', () => moveRule(idx, -1));
    tr.querySelector('[data-action="down"]').addEventListener('click', () => moveRule(idx, 1));
    tr.querySelector('[data-action="toggle"]').addEventListener('change', (e) => toggleRule(rule, e.target.checked));
    tr.querySelector('[data-action="edit"]').addEventListener('click', () => openRuleModal(rule));
    tr.querySelector('[data-action="delete"]').addEventListener('click', () => deleteRule(rule));
    rulesBody.appendChild(tr);
  });
}

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);
}

async function moveRule(idx, dir) {
  const newIdx = idx + dir;
  if (newIdx < 0 || newIdx >= rulesCache.length) return;
  const order = rulesCache.map((r) => r.id);
  [order[idx], order[newIdx]] = [order[newIdx], order[idx]];
  const data = await api('/api/rules/reorder', { method: 'POST', body: JSON.stringify({ order }) });
  rulesCache = data.rules;
  renderRules();
}

async function toggleRule(rule, enabled) {
  await api(`/api/rules/${rule.id}`, { method: 'PUT', body: JSON.stringify({ enabled }) });
  await loadRules();
}

async function deleteRule(rule) {
  if (!confirm(`确定删除规则 "${rule.name}" ?`)) return;
  await api(`/api/rules/${rule.id}`, { method: 'DELETE' });
  await loadRules();
}

function openRuleModal(rule) {
  ruleForm.reset();
  if (rule) {
    ruleModalTitle.textContent = '编辑规则';
    ruleForm.id.value = rule.id;
    ruleForm.name.value = rule.name;
    ruleForm.action.value = rule.action;
    ruleForm.protocol.value = rule.protocol;
    ruleForm.src.value = rule.src;
    ruleForm.dst_port.value = rule.dst_port;
    ruleForm.enabled.checked = rule.enabled;
  } else {
    ruleModalTitle.textContent = '新建规则';
    ruleForm.id.value = '';
  }
  ruleModal.classList.remove('hidden');
}

function closeRuleModal() {
  ruleModal.classList.add('hidden');
}

document.getElementById('addRuleBtn').addEventListener('click', () => openRuleModal(null));
document.getElementById('cancelRuleBtn').addEventListener('click', closeRuleModal);

ruleForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData(ruleForm);
  const payload = {
    name: fd.get('name'),
    action: fd.get('action'),
    protocol: fd.get('protocol'),
    src: fd.get('src') || 'any',
    dst_port: fd.get('dst_port') || 'any',
    enabled: fd.get('enabled') === 'on',
  };
  const id = fd.get('id');
  try {
    if (id) {
      await api(`/api/rules/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
    } else {
      await api('/api/rules', { method: 'POST', body: JSON.stringify(payload) });
    }
    closeRuleModal();
    await loadRules();
  } catch (err) {
    alert('保存失败: ' + err.message);
  }
});

// ---------- Settings -------------------------------------------------------

document.getElementById('defaultAction').addEventListener('change', async (e) => {
  await api('/api/settings', { method: 'POST', body: JSON.stringify({ default_action: e.target.value }) });
});

document.getElementById('simToggle').addEventListener('change', async (e) => {
  await api('/api/settings', { method: 'POST', body: JSON.stringify({ simulator_enabled: e.target.checked }) });
});

async function loadSettings() {
  const data = await api('/api/settings');
  document.getElementById('proxyPort').textContent = data.proxy_port;
  document.getElementById('ncPort').textContent = data.proxy_port;
  document.getElementById('defaultAction').value = data.default_action;
  document.getElementById('simToggle').checked = data.simulator_enabled;
}

// ---------- Tester -----------------------------------------------------------

document.getElementById('testForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const payload = {
    protocol: fd.get('protocol'),
    src_ip: fd.get('src_ip'),
    dst_port: Number(fd.get('dst_port')),
  };
  const data = await api('/api/test', { method: 'POST', body: JSON.stringify(payload) });
  const box = document.getElementById('testResult');
  box.className = 'test-result ' + data.action;
  const ruleName = data.rule ? data.rule.name : '默认策略';
  box.innerHTML = `结果: ${actionTag(data.action)} &nbsp; 命中规则: <strong>${escapeHtml(ruleName)}</strong>`;
});

// ---------- Logs / SSE -------------------------------------------------------

function addLogRow(entry) {
  const tr = document.createElement('tr');
  const sourceLabel = { real: '真实连接', simulated: '模拟流量', manual: '手动测试' }[entry.source] || entry.source;
  tr.innerHTML = `
    <td>${entry.time}</td>
    <td>${sourceLabel}</td>
    <td>${escapeHtml(entry.src_ip)}:${entry.src_port}</td>
    <td>${entry.protocol}</td>
    <td>${entry.dst_port}</td>
    <td>${actionTag(entry.action)}</td>
    <td>${escapeHtml(entry.rule)}</td>
  `;
  logBody.insertBefore(tr, logBody.firstChild);
  while (logBody.children.length > 200) {
    logBody.removeChild(logBody.lastChild);
  }
}

function updateStats(stats) {
  document.getElementById('statAllowed').textContent = stats.allowed;
  document.getElementById('statDenied').textContent = stats.denied;
  document.getElementById('statTotal').textContent = stats.allowed + stats.denied;
}

async function loadLogs() {
  const data = await api('/api/logs?limit=100');
  data.logs.forEach(addLogRow);
  updateStats(data.stats);
}

document.getElementById('clearLogBtn').addEventListener('click', () => {
  logBody.innerHTML = '';
});

function connectStream() {
  const es = new EventSource('/api/stream');
  es.onmessage = (e) => {
    if (!e.data) return;
    const entry = JSON.parse(e.data);
    addLogRow(entry);
    api('/api/stats').then(updateStats).catch(() => {});
  };
  es.onerror = () => {
    es.close();
    setTimeout(connectStream, 2000);
  };
}

// ---------- Init -------------------------------------------------------------

(async function init() {
  await loadSettings();
  await loadRules();
  await loadLogs();
  connectStream();
})();
