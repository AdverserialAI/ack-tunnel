(() => {
  'use strict';

  let appState = null;
  let tokenVisible = false;

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const TITLES = {
    overview: ['Overview', 'Hardware-verified confidential tunnel for Adverserial AI text models'],
    agents: ['Coding Agents', 'One-click auto-configuration with reversible config journals across macOS, Windows & Linux'],
    models: ['Models & Pricing', 'Adverserial AI text-only confidential TEE catalog (+50% audited markup)'],
    usage: ['Usage & Receipts', 'Live token spend and ES256 cryptographic inference receipts'],
    settings: ['Settings', 'Adverserial AI API key vault and loopback listener controls'],
  };

  function showBanner(msg, kind = 'ok') {
    const el = $('banner');
    if (!msg) { el.classList.add('hidden'); return; }
    el.textContent = msg;
    el.className = `banner ${kind}`;
  }

  function switchTab(tab) {
    document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${tab}`));
    const [t, sub] = TITLES[tab] || ['ACK Tunnel', ''];
    $('page-title').textContent = t;
    $('page-subtitle').textContent = sub;
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || data.message || `HTTP ${res.status}`);
    return data;
  }

  function fmtMoney(v) {
    if (!v || v < 0.0001) return '$0.0000';
    return v < 0.01 ? `$${v.toFixed(5)}` : `$${v.toFixed(4)}`;
  }

  function render() {
    if (!appState) return;
    const s = appState;
    $('sidebar-os').textContent = `${s.os}/${s.arch} · v${s.version}`;

    const pill = $('global-status-pill');
    const verified = Boolean(s.proof && s.proof.verified);
    if (s.tunnel_running && verified) {
      pill.textContent = 'PROTECTED · TEE VERIFIED';
      pill.className = 'status-pill ok';
    } else if (s.proof && !verified) {
      pill.textContent = 'VERIFICATION FAILED';
      pill.className = 'status-pill err';
    } else {
      pill.textContent = 'TUNNEL STOPPED';
      pill.className = 'status-pill';
    }

    const toggleBtn = $('btn-toggle-tunnel');
    toggleBtn.textContent = s.tunnel_running ? 'Stop Tunnel' : 'Start Tunnel';
    toggleBtn.className = s.tunnel_running ? 'btn btn-danger' : 'btn btn-primary';

    // Local API panel
    $('local-api-url').textContent = s.proxy_api_url || `http://${s.listen_host}:${s.listen_port}/v1`;
    $('local-api-token').textContent = tokenVisible ? (s.local_token || '') : 'ackt_••••••••••••••••';
    $('btn-reveal-token').textContent = tokenVisible ? 'Hide' : 'Show';
    $('local-api-badge').textContent = s.tunnel_running ? 'Listening (127.0.0.1)' : 'Stopped';
    $('local-api-badge').className = s.tunnel_running ? 'badge badge-ok' : 'badge';
    $('overview-key-mask').textContent = s.key_configured ? `${s.key_mask} (verified)` : 'Not configured';
    $('overview-default-model').textContent = s.default_model;

    // Checks list
    const checksEl = $('checks-list');
    checksEl.innerHTML = '';
    if (s.proof) {
      $('attest-summary').textContent = s.proof.verified
        ? `Verified ${s.proof.proxy_version} · Expires ${s.proof.expires_at} · Policy ${s.proof.policy_sha256.slice(0, 22)}…`
        : (s.proof.error || 'Attestation check failed');
      (s.proof.checks || []).forEach((c) => {
        const div = document.createElement('div');
        div.className = 'check-row';
        div.innerHTML = `<span class="check-badge ${c.status === 'pass' ? 'pass' : 'fail'}">${c.status === 'pass' ? 'PASS' : 'FAIL'}</span><div><div class="check-title">${esc(c.title)}</div><div class="check-detail">${esc(c.detail)}</div></div>`;
        checksEl.appendChild(div);
      });
    } else {
      $('attest-summary').textContent = 'Click "Re-verify now" or "Start Tunnel" to run all 6 hardware checks.';
    }

    // Populate model dropdowns (STRICTLY the 3 Adverserial AI models)
    const modelOptionsHtml = (s.models || []).map((m) =>
      `<option value="${esc(m.id)}" ${m.id === s.default_model ? 'selected' : ''}>${esc(m.name)} (${esc(m.id)}) — $${m.pricing.input_per_1m_usd.toFixed(2)}/$${m.pricing.output_per_1m_usd.toFixed(2)}</option>`
    ).join('');
    $('agent-default-model').innerHTML = modelOptionsHtml;
    $('settings-default-model').innerHTML = modelOptionsHtml;
    $('settings-port').value = s.listen_port || 8787;

    // Settings key badge
    $('settings-key-badge').textContent = s.key_configured ? `Active · ${s.key_mask}` : 'Not configured';
    $('settings-key-badge').className = s.key_configured ? 'badge badge-ok' : 'badge';

    // Overview detected agents
    const ovAgents = $('overview-agents');
    const installed = (s.agents || []).filter((a) => a.installed || a.connected);
    if (installed.length === 0) {
      ovAgents.innerHTML = '<div class="muted-sm">No supported coding harnesses found on PATH yet. Open the Agents tab to configure any harness manually.</div>';
    } else {
      ovAgents.innerHTML = installed.slice(0, 4).map((a) => `
        <div class="row-item">
          <div>
            <strong>${esc(a.name)}</strong>
            <div class="muted-sm">${a.connected ? `Connected · ${esc(a.default_model)}` : 'Installed · Not connected'}</div>
          </div>
          <button class="btn ${a.connected ? 'btn-danger' : 'btn-primary'} btn-sm" data-agent-toggle="${esc(a.id)}" data-connected="${a.connected ? '1' : '0'}">${a.connected ? 'Disconnect' : 'Connect'}</button>
        </div>
      `).join('');
    }

    // Agents full grid
    const agGrid = $('agents-grid');
    agGrid.innerHTML = (s.agents || []).map((a) => `
      <div class="agent-card ${a.connected ? 'connected' : ''}">
        <div class="agent-head">
          <div class="agent-name">${esc(a.name)}</div>
          <span class="badge ${a.connected ? 'badge-ok' : ''}">${a.connected ? 'Connected' : (a.installed ? 'Detected' : 'Not installed')}</span>
        </div>
        <div class="muted-sm">${esc(a.description)}</div>
        <div class="agent-path">Surface: ${esc(a.surface)} · Config: ${esc(a.config_path)}</div>
        <div class="btn-row">
          <button class="btn ${a.connected ? 'btn-danger' : 'btn-primary'} btn-sm" data-agent-toggle="${esc(a.id)}" data-connected="${a.connected ? '1' : '0'}">${a.connected ? 'Disconnect & Restore' : 'Connect (3 Models)'}</button>
          ${a.connected ? `<button class="btn btn-ghost btn-sm" data-agent-update="${esc(a.id)}">Update Model</button>` : ''}
        </div>
      </div>
    `).join('');

    // Models table (STRICTLY text-only Adverserial AI trio)
    $('models-tbody').innerHTML = (s.models || []).map((m) => `
      <tr>
        <td><strong>${esc(m.name)}</strong><div class="muted-sm">${esc(m.role)} · Text</div></td>
        <td><code>${esc(m.id)}</code></td>
        <td>${esc(m.hardware)}</td>
        <td><code>${(m.context_length / 1024).toFixed(0)}K</code> / <code>${(m.max_output_length / 1024).toFixed(0)}K</code></td>
        <td><strong>$${m.pricing.input_per_1m_usd.toFixed(2)}</strong></td>
        <td><strong>$${m.pricing.output_per_1m_usd.toFixed(2)}</strong></td>
        <td>$${m.pricing.cache_read_per_1m_usd.toFixed(3)}</td>
        <td>${m.id === s.default_model ? '<span class="badge badge-ok">Default</span>' : `<button class="btn btn-ghost btn-xs" data-set-default="${esc(m.id)}">Set default</button>`}</td>
      </tr>
    `).join('');

    // Usage stats + records
    const u = s.usage || { total_requests: 0, verified_receipts: 0, total_input_tokens: 0, total_output_tokens: 0, total_cost_usd: 0, by_model: [], records: [] };
    $('usage-stats').innerHTML = `
      <div class="stat-card"><div class="stat-label">Total Requests</div><div class="stat-value">${u.total_requests}</div></div>
      <div class="stat-card"><div class="stat-label">Verified Receipts</div><div class="stat-value" style="color:#6ee7b7">${u.verified_receipts}</div></div>
      <div class="stat-card"><div class="stat-label">Total Tokens</div><div class="stat-value">${((u.total_input_tokens + u.total_output_tokens) / 1000).toFixed(1)}K</div></div>
      <div class="stat-card"><div class="stat-label">Estimated Spend</div><div class="stat-value">${fmtMoney(u.total_cost_usd)}</div></div>
    `;
    $('usage-by-model').innerHTML = (u.by_model || []).map((bm) => `
      <tr>
        <td><strong>${esc(bm.model_name)}</strong> <code>${esc(bm.model)}</code></td>
        <td>${bm.requests}</td>
        <td>${bm.input_tokens.toLocaleString()}</td>
        <td>${bm.output_tokens.toLocaleString()}</td>
        <td><strong>${fmtMoney(bm.cost_usd)}</strong></td>
      </tr>
    `).join('');

    const recs = u.records || [];
    $('usage-records').innerHTML = recs.length === 0
      ? '<tr><td colspan="7" class="muted-sm">No confidential requests recorded yet. Connect a harness or call the Local API to see live ES256 signed receipts here.</td></tr>'
      : recs.map((r) => `
        <tr>
          <td><code>${esc(r.timestamp.replace('T', ' ').slice(0, 19))}</code></td>
          <td><strong>${esc(r.model_name || r.model)}</strong></td>
          <td><code>${esc(r.surface)}</code></td>
          <td>${r.input_tokens.toLocaleString()} / ${r.output_tokens.toLocaleString()}</td>
          <td>${fmtMoney(r.cost_usd)}</td>
          <td>${r.latency_ms} ms</td>
          <td>${r.receipt_verified ? `<button class="btn btn-ghost btn-xs" data-view-receipt="${esc(r.id)}">✓ ES256 Verified</button>` : `<span class="badge badge-err">${esc(r.status)}</span>`}</td>
        </tr>
      `).join('');

    const ovUsage = $('overview-usage');
    ovUsage.innerHTML = recs.length === 0
      ? '<div class="muted-sm">No requests in this session yet. Connect Claude Code, Codex, OpenCode, or another harness to route through ACK Tunnel.</div>'
      : recs.slice(0, 5).map((r) => `
        <div class="row-item">
          <div>
            <strong>${esc(r.model_name || r.model)}</strong> <code style="font-size:11px">${esc(r.surface)}</code>
            <div class="muted-sm">${r.input_tokens + r.output_tokens} tokens · ${fmtMoney(r.cost_usd)} · ${r.latency_ms}ms</div>
          </div>
          ${r.receipt_verified ? `<button class="btn btn-ghost btn-xs" data-view-receipt="${esc(r.id)}">Receipt ✓</button>` : `<span class="badge badge-err">Error</span>`}
        </div>
      `).join('');
  }

  async function refresh() {
    try {
      appState = await api('/api/state');
      render();
    } catch (e) {
      showBanner(`Could not load ACK Tunnel state: ${e.message}`, 'err');
    }
  }

  // Navigation & actions
  document.addEventListener('click', async (ev) => {
    const navBtn = ev.target.closest('.nav-item');
    if (navBtn) { switchTab(navBtn.dataset.tab); return; }

    const gotoBtn = ev.target.closest('[data-goto]');
    if (gotoBtn) { switchTab(gotoBtn.dataset.goto); return; }

    const copyBtn = ev.target.closest('[data-copy]');
    if (copyBtn) {
      const txt = $(copyBtn.dataset.copy)?.textContent || '';
      await navigator.clipboard.writeText(txt);
      showBanner('Copied to clipboard.', 'ok');
      return;
    }
    if (ev.target.closest('[data-copy-token]')) {
      await navigator.clipboard.writeText(appState?.local_token || '');
      showBanner('Copied local tunnel token to clipboard.', 'ok');
      return;
    }

    const toggleAgent = ev.target.closest('[data-agent-toggle]');
    if (toggleAgent) {
      const id = toggleAgent.dataset.agentToggle;
      const connected = toggleAgent.dataset.connected === '1';
      try {
        if (connected) {
          await api(`/api/agents/${id}/disconnect`, { method: 'POST' });
          showBanner(`Disconnected ${id} and restored its original config.`, 'ok');
        } else {
          const model = $('agent-default-model').value || appState.default_model;
          await api(`/api/agents/${id}/connect`, { method: 'POST', body: JSON.stringify({ model }) });
          showBanner(`Connected ${id} to ACK Tunnel with CyberGLM, CyberKimi & CyberSeek (default: ${model}).`, 'ok');
        }
        await refresh();
      } catch (e) { showBanner(e.message, 'err'); }
      return;
    }

    const updateAgent = ev.target.closest('[data-agent-update]');
    if (updateAgent) {
      const id = updateAgent.dataset.agentUpdate;
      const model = $('agent-default-model').value || appState.default_model;
      try {
        await api(`/api/agents/${id}/connect`, { method: 'POST', body: JSON.stringify({ model }) });
        showBanner(`Updated ${id} default model to ${model}.`, 'ok');
        await refresh();
      } catch (e) { showBanner(e.message, 'err'); }
      return;
    }

    const defBtn = ev.target.closest('[data-set-default]');
    if (defBtn) {
      try {
        appState = await api('/api/settings', { method: 'POST', body: JSON.stringify({ default_model: defBtn.dataset.setDefault }) });
        render();
        showBanner(`Default model set to ${defBtn.dataset.setDefault}.`, 'ok');
      } catch (e) { showBanner(e.message, 'err'); }
      return;
    }

    const rcptBtn = ev.target.closest('[data-view-receipt]');
    if (rcptBtn) {
      const rec = (appState?.usage?.records || []).find((r) => r.id === rcptBtn.dataset.viewReceipt);
      if (rec) {
        $('receipt-body').textContent = JSON.stringify({
          id: rec.id,
          timestamp: rec.timestamp,
          model: rec.model,
          receipt_verified: rec.receipt_verified,
          request_nonce: rec.request_nonce,
          tls_spki_sha256: rec.tls_spki_sha256,
          compose_hash: rec.compose_hash,
          receipt_claims: rec.receipt_claims,
          receipt_jws: rec.receipt,
        }, null, 2);
        $('receipt-modal').classList.remove('hidden');
      }
      return;
    }
  });

  $('btn-toggle-tunnel').addEventListener('click', async () => {
    try {
      const endpoint = appState?.tunnel_running ? '/api/tunnel/stop' : '/api/tunnel/start';
      appState = await api(endpoint, { method: 'POST' });
      render();
      showBanner(appState.tunnel_running ? 'ACK Tunnel verified and started on 127.0.0.1.' : 'ACK Tunnel stopped.', 'ok');
    } catch (e) { showBanner(e.message, 'err'); }
  });

  $('btn-reverify').addEventListener('click', async () => {
    try {
      showBanner('Running fresh hardware & Rekor attestation check…', 'ok');
      await api('/api/attest/verify', { method: 'POST' });
      await refresh();
      showBanner('Hardware & Rekor attestation verified.', 'ok');
    } catch (e) { showBanner(e.message, 'err'); }
  });

  $('btn-reveal-token').addEventListener('click', () => { tokenVisible = !tokenVisible; render(); });
  $('btn-goto-key').addEventListener('click', () => switchTab('settings'));
  $('btn-refresh-agents').addEventListener('click', refresh);
  $('btn-refresh-usage').addEventListener('click', refresh);
  $('btn-close-receipt').addEventListener('click', () => $('receipt-modal').classList.add('hidden'));
  $('btn-close-examples').addEventListener('click', () => $('examples-modal').classList.add('hidden'));

  $('btn-show-examples').addEventListener('click', () => {
    const url = appState?.proxy_api_url || 'http://127.0.0.1:8787/v1';
    const tok = appState?.local_token || 'ackt_...';
    $('examples-body').textContent =
`# 1. List verified Adverserial AI models
curl -sS ${url}/models

# 2. Confidential OpenAI Chat Completions (CyberGLM default)
curl -sS ${url}/chat/completions \\
  -H "Authorization: Bearer ${tok}" \\
  -H "Content-Type: application/json" \\
  -d '{"model":"adverserial/cyberglm","messages":[{"role":"user","content":"Hello from ACK Tunnel"}]}'

# 3. Use with OpenAI Python SDK
from openai import OpenAI
client = OpenAI(base_url="${url}", api_key="${tok}")
resp = client.chat.completions.create(
    model="adverserial/cyberkimi",
    messages=[{"role": "user", "content": "Analyze this architecture."}]
)`;
    $('examples-modal').classList.remove('hidden');
  });

  $('btn-save-key').addEventListener('click', async () => {
    const key = $('input-api-key').value.trim();
    if (!key) { $('key-feedback').textContent = 'Enter your Adverserial AI API key first.'; return; }
    $('key-feedback').textContent = 'Verifying key against billing.adverserial.ai…';
    try {
      const res = await api('/api/key/save', { method: 'POST', body: JSON.stringify({ api_key: key }) });
      $('input-api-key').value = '';
      $('key-feedback').textContent = res.message || 'API key verified and encrypted in local vault.';
      showBanner('Adverserial AI API key verified and saved.', 'ok');
      await refresh();
    } catch (e) {
      $('key-feedback').textContent = e.message;
      showBanner(e.message, 'err');
    }
  });

  $('btn-clear-key').addEventListener('click', async () => {
    appState = await api('/api/key/clear', { method: 'POST' });
    render();
    showBanner('Removed saved API key.', 'ok');
  });

  $('btn-save-settings').addEventListener('click', async () => {
    try {
      appState = await api('/api/settings', {
        method: 'POST',
        body: JSON.stringify({
          default_model: $('settings-default-model').value,
          listen_port: Number($('settings-port').value),
        }),
      });
      render();
      $('settings-feedback').textContent = 'Settings saved (restart tunnel to apply port changes).';
    } catch (e) { $('settings-feedback').textContent = e.message; }
  });

  refresh();
  setInterval(refresh, 15000);
})();
