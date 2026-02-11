/* =============================================
   DOMAIN RECON — Frontend Logic
   ============================================= */

// ── Grid canvas background ────────────────────────
(function () {
  const canvas = document.getElementById('grid-canvas');
  const ctx = canvas.getContext('2d');
  let W, H;

  function resize() {
    W = canvas.width  = window.innerWidth;
    H = canvas.height = window.innerHeight;
  }
  resize();
  window.addEventListener('resize', resize);

  function draw() {
    ctx.clearRect(0, 0, W, H);
    const spacing = 60;
    ctx.strokeStyle = '#1a2d3f';
    ctx.lineWidth = 0.5;
    for (let x = 0; x <= W; x += spacing) {
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke();
    }
    for (let y = 0; y <= H; y += spacing) {
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke();
    }
    // Accent dots at intersections
    ctx.fillStyle = 'rgba(0, 212, 255, 0.25)';
    for (let x = 0; x <= W; x += spacing) {
      for (let y = 0; y <= H; y += spacing) {
        ctx.beginPath();
        ctx.arc(x, y, 1, 0, Math.PI * 2);
        ctx.fill();
      }
    }
  }
  draw();
  window.addEventListener('resize', draw);
})();

// ── Tab switching ─────────────────────────────────
document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
    tab.classList.add('active');
    document.getElementById('panel-' + tab.dataset.tab).classList.add('active');
  });
});

// ── Enter key trigger ─────────────────────────────
document.getElementById('domain-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') runFullScan();
});

// ── Status helpers ────────────────────────────────
function setStatus(msg) {
  document.getElementById('status-text').textContent = '// ' + msg;
}
function activateDot(id, cls) {
  const dot = document.getElementById(id);
  if (dot) { dot.className = 'dot ' + cls; }
}

// ── Loading overlay ───────────────────────────────
let progressInterval;
function showLoading(msg, progress) {
  document.getElementById('loading-overlay').classList.remove('hidden');
  document.getElementById('loader-text').textContent = msg;
  document.getElementById('loader-bar').style.width = (progress || 5) + '%';
}
function updateLoading(msg, progress) {
  document.getElementById('loader-text').textContent = msg;
  document.getElementById('loader-bar').style.width = progress + '%';
}
function hideLoading() {
  document.getElementById('loading-overlay').classList.add('hidden');
  document.getElementById('loader-bar').style.width = '0%';
}

// ── API call helper ───────────────────────────────
async function callApi(endpoint, domain) {
  const resp = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain })
  });
  return resp.json();
}

// ── Escape HTML ───────────────────────────────────
function esc(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// ── Main scan ─────────────────────────────────────
async function runFullScan() {
  const domain = document.getElementById('domain-input').value.trim();
  if (!domain) {
    setStatus('ERROR — Please enter a domain');
    return;
  }

  const opts = {
    dns:        document.getElementById('opt-dns').checked,
    whois:      document.getElementById('opt-whois').checked,
    subdomains: document.getElementById('opt-subdomains').checked,
    ports:      document.getElementById('opt-ports').checked,
    headers:    document.getElementById('opt-headers').checked,
    ssl:        document.getElementById('opt-ssl').checked,
    geoip:      document.getElementById('opt-geoip').checked,
  };

  // Reset UI
  document.getElementById('results-container').classList.add('hidden');
  document.getElementById('summary-row').innerHTML = '';
  ['dns', 'whois', 'subdomain', 'port', 'header', 'ssl', 'geoip'].forEach(id => {
    const el = document.getElementById(id + '-results');
    if (el) el.innerHTML = '';
  });

  const btn = document.getElementById('scan-btn');
  btn.classList.add('loading');
  btn.querySelector('.btn-text').textContent = 'SCANNING...';

  setStatus(`Scanning ${domain}...`);
  showLoading(`Initializing scan for ${domain}`, 5);

  const tasks = [];
  let progress = 5;
  const step = 85 / Math.max(Object.values(opts).filter(Boolean).length, 1);

  // Collect all scan results for AI
  const scanCollector = { domain };

  try {
    if (opts.dns) {
      tasks.push((async () => {
        updateLoading('Resolving DNS records...', progress += step);
        setStatus('Querying DNS records...');
        const data = await callApi('/api/dns', domain);
        renderDNS(data);
        scanCollector.dns = data;
        activateDot('dot-dns', 'active-green');
      })());
    }

    if (opts.whois) {
      tasks.push((async () => {
        updateLoading('Fetching WHOIS data...', progress += step);
        setStatus('Fetching WHOIS info...');
        const data = await callApi('/api/whois', domain);
        renderWhois(data);
        scanCollector.whois = data;
        activateDot('dot-whois', 'active-blue');
      })());
    }

    if (opts.geoip) {
      tasks.push((async () => {
        updateLoading('Geolocating IP...', progress += step);
        const data = await callApi('/api/geoip', domain);
        renderGeoIP(data);
        scanCollector.geoip = data;
      })());
    }

    if (opts.ssl) {
      tasks.push((async () => {
        updateLoading('Inspecting SSL certificate...', progress += step);
        const data = await callApi('/api/ssl', domain);
        renderSSL(data);
        scanCollector.ssl = data;
        activateDot('dot-ssl', 'active-red');
      })());
    }

    if (opts.headers) {
      tasks.push((async () => {
        updateLoading('Fetching HTTP headers...', progress += step);
        const data = await callApi('/api/http_headers', domain);
        renderHeaders(data);
        scanCollector.http_headers = data;
      })());
    }

    // Run all parallel tasks
    await Promise.allSettled(tasks);

    // Sequential heavy tasks
    if (opts.subdomains) {
      updateLoading('Enumerating subdomains (this may take ~30s)...', 70);
      setStatus('Brute-forcing subdomains...');
      const data = await callApi('/api/subdomains', domain);
      renderSubdomains(data);
      scanCollector.subdomains = data;
    }

    if (opts.ports) {
      updateLoading('Scanning common ports...', 88);
      setStatus('Scanning ports...');
      activateDot('dot-ports', 'active-yellow');
      const data = await callApi('/api/portscan', domain);
      renderPorts(data);
      scanCollector.ports = data;
    }

    updateLoading('Finalizing results...', 100);
    renderSummary(domain);

    // ── Notify AI module of completed scan ──────────
    if (typeof window.onScanComplete === 'function') {
      window.onScanComplete(scanCollector);
    }

    setTimeout(() => {
      hideLoading();
      document.getElementById('results-container').classList.remove('hidden');
      setStatus(`Scan complete — ${domain}`);
    }, 500);

  } catch (err) {
    hideLoading();
    setStatus(`ERROR — ${err.message}`);
  }

  btn.classList.remove('loading');
  btn.querySelector('.btn-text').textContent = 'SCAN';
}

// ── Render: Summary cards ─────────────────────────
function renderSummary(domain) {
  const container = document.getElementById('summary-row');
  const ip = container.dataset.ip || '—';
  container.innerHTML = `
    <div class="summary-card">
      <div class="card-label">TARGET DOMAIN</div>
      <div class="card-value" style="font-size:1rem">${esc(domain)}</div>
      <div class="card-sub">Primary target</div>
    </div>
    <div class="summary-card" id="sc-ip">
      <div class="card-label">RESOLVED IP</div>
      <div class="card-value" id="sc-ip-val">—</div>
      <div class="card-sub">IPv4 address</div>
    </div>
    <div class="summary-card">
      <div class="card-label">OPEN PORTS</div>
      <div class="card-value" id="sc-ports-val">—</div>
      <div class="card-sub">Common ports</div>
    </div>
    <div class="summary-card">
      <div class="card-label">SUBDOMAINS</div>
      <div class="card-value" id="sc-subs-val">—</div>
      <div class="card-sub">Discovered</div>
    </div>
    <div class="summary-card">
      <div class="card-label">SSL EXPIRY</div>
      <div class="card-value" id="sc-ssl-val">—</div>
      <div class="card-sub">Days remaining</div>
    </div>
  `;
}

// ── Render: DNS ───────────────────────────────────
function renderDNS(data) {
  const el = document.getElementById('dns-results');
  if (data.error) { el.innerHTML = `<div class="error-msg">${esc(data.error)}</div>`; return; }

  const records = data.records || {};
  if (!Object.keys(records).length) {
    el.innerHTML = `<div class="empty-msg">No DNS records found</div>`;
    return;
  }

  const colorMap = { A:'', AAAA:'', MX:'mx', TXT:'txt', NS:'ns', CNAME:'', SOA:'', PTR:'', SRV:'', CAA:'' };
  let html = '';

  // Show A record IP in summary
  if (records.A && records.A.length) {
    const scIp = document.getElementById('sc-ip-val');
    if (scIp) scIp.textContent = records.A[0];
  }

  for (const [type, values] of Object.entries(records)) {
    if (type === 'REVERSE') continue;
    const cls = colorMap[type] || '';
    html += `<div class="rtype-block">
      <div class="rtype-label ${cls}">${esc(type)}</div>`;
    values.forEach((v, i) => {
      html += `<div class="record-row">
        <span class="record-idx">[${i + 1}]</span>
        <span class="record-val">${esc(v)}</span>
      </div>`;
    });
    html += `</div>`;
  }

  if (records.REVERSE) {
    html += `<div class="rtype-block"><div class="rtype-label">PTR / REVERSE</div>`;
    records.REVERSE.forEach(r => {
      html += `<div class="record-row">
        <span class="record-val">${esc(r.ip)}</span>
        <span style="color:var(--text-dim)">→</span>
        <span class="record-val">${esc(r.hostname)}</span>
      </div>`;
    });
    html += `</div>`;
  }

  el.innerHTML = html;
}

// ── Render: WHOIS ─────────────────────────────────
function renderWhois(data) {
  const el = document.getElementById('whois-results');
  if (data.error) { el.innerHTML = `<div class="error-msg">${esc(data.error)}</div>`; return; }

  const w = data.whois || {};
  if (!Object.keys(w).length) {
    el.innerHTML = `<div class="empty-msg">No WHOIS data found</div>`;
    return;
  }

  const labels = {
    domain_name: 'Domain Name', registrar: 'Registrar', creation_date: 'Created',
    expiration_date: 'Expires', updated_date: 'Updated', status: 'Status',
    emails: 'Emails', dnssec: 'DNSSEC', name: 'Name', org: 'Organisation',
    address: 'Address', city: 'City', state: 'State', country: 'Country',
    name_servers: 'Nameservers'
  };

  let html = `<div class="whois-grid">`;
  for (const [key, label] of Object.entries(labels)) {
    let val = w[key];
    if (!val) continue;
    if (Array.isArray(val)) val = val.join(', ');
    html += `<div class="whois-item">
      <div class="whois-key">${label}</div>
      <div class="whois-val">${esc(val)}</div>
    </div>`;
  }
  html += `</div>`;
  el.innerHTML = html;
}

// ── Render: Subdomains ────────────────────────────
function renderSubdomains(data) {
  const el = document.getElementById('subdomain-results');
  const subs = data.subdomains || [];

  const scSubs = document.getElementById('sc-subs-val');
  if (scSubs) scSubs.textContent = subs.length;

  if (!subs.length) {
    el.innerHTML = `<div class="empty-msg">No subdomains discovered from wordlist</div>`;
    return;
  }

  let html = `<table class="sub-table">
    <thead><tr><th>#</th><th>SUBDOMAIN</th><th>IP ADDRESS(ES)</th></tr></thead>
    <tbody>`;
  subs.forEach((s, i) => {
    html += `<tr>
      <td style="color:var(--text-dim);width:2.5rem">${i + 1}</td>
      <td class="sub-domain">${esc(s.subdomain)}</td>
      <td class="sub-ip">${s.ips.join(', ')}</td>
    </tr>`;
  });
  html += `</tbody></table>`;
  el.innerHTML = html;
}

// ── Render: Ports ─────────────────────────────────
function renderPorts(data) {
  const el = document.getElementById('port-results');
  if (data.error) { el.innerHTML = `<div class="error-msg">${esc(data.error)}</div>`; return; }

  const ports = data.open_ports || [];
  const scPorts = document.getElementById('sc-ports-val');
  if (scPorts) scPorts.textContent = ports.length;

  if (!ports.length) {
    el.innerHTML = `<div class="empty-msg">No open ports found in common port list</div>`;
    return;
  }

  const ipLine = data.ip ? `<p style="margin-bottom:0.8rem;font-size:0.82rem;color:var(--text-dim)">Resolved IP: <span style="color:var(--accent)">${esc(data.ip)}</span></p>` : '';

  let html = ipLine + `<table class="port-table">
    <thead><tr><th>PORT</th><th>SERVICE</th><th>STATUS</th><th>BANNER</th></tr></thead>
    <tbody>`;
  ports.forEach(p => {
    html += `<tr>
      <td class="port-num">${p.port}</td>
      <td class="port-service">${esc(p.service)}</td>
      <td><span class="badge-open">OPEN</span></td>
      <td class="port-banner">${esc(p.banner || '—')}</td>
    </tr>`;
  });
  html += `</tbody></table>`;
  el.innerHTML = html;
}

// ── Render: HTTP Headers ──────────────────────────
function renderHeaders(data) {
  const el = document.getElementById('header-results');
  if (data.error) { el.innerHTML = `<div class="error-msg">${esc(data.error)}</div>`; return; }

  const results = data.results || {};
  let html = '';

  for (const [scheme, info] of Object.entries(results)) {
    if (info.error) {
      html += `<div class="header-scheme-block">
        <div class="scheme-title">${scheme.toUpperCase()}</div>
        <div class="error-msg">${esc(info.error)}</div>
      </div>`;
      continue;
    }

    const code = info.status_code;
    const cls = code >= 500 ? 's5xx' : code >= 400 ? 's4xx' : code >= 300 ? 's3xx' : 's2xx';
    html += `<div class="header-scheme-block">
      <div class="scheme-title">
        ${scheme.toUpperCase()}
        <span class="status-pill ${cls}">${code}</span>
        <span style="font-size:0.75rem;color:var(--text-dim);font-weight:400">${esc(info.url || '')}</span>
      </div>`;

    if (info.redirect_chain && info.redirect_chain.length) {
      html += `<div style="margin-bottom:0.6rem;font-size:0.78rem;color:var(--text-dim)">
        Redirected via: ${info.redirect_chain.map(u => `<span style="color:var(--warn)">${esc(u)}</span>`).join(' → ')}
      </div>`;
    }

    for (const [k, v] of Object.entries(info.headers || {})) {
      html += `<div class="header-row">
        <span class="h-key">${esc(k)}</span>
        <span class="h-val">${esc(v)}</span>
      </div>`;
    }
    html += `</div>`;
  }

  el.innerHTML = html || `<div class="empty-msg">No header data</div>`;
}

// ── Render: SSL ───────────────────────────────────
function renderSSL(data) {
  const el = document.getElementById('ssl-results');
  if (data.error) { el.innerHTML = `<div class="error-msg">${esc(data.error)}</div>`; return; }

  const ssl = data.ssl || {};
  const days = ssl.days_until_expiry;
  const scSsl = document.getElementById('sc-ssl-val');
  if (scSsl && days !== null && days !== undefined) scSsl.textContent = days;

  let expClass = 'expiry-ok';
  if (days !== null && days < 30) expClass = 'expiry-warn';
  if (days !== null && days < 0)  expClass = 'expiry-dead';

  const fields = [
    ['Common Name', ssl.subject?.commonName],
    ['Organisation', ssl.subject?.organizationName],
    ['Issuer', ssl.issuer?.commonName],
    ['Issuer Org', ssl.issuer?.organizationName],
    ['Not Before', ssl.not_before],
    ['Not After',  ssl.not_after],
    ['Serial Number', ssl.serial_number],
    ['TLS Version', ssl.version !== undefined ? 'TLS v' + ssl.version : null],
  ];

  let html = `<div class="ssl-grid">`;
  fields.forEach(([label, val]) => {
    if (!val) return;
    html += `<div class="whois-item">
      <div class="whois-key">${label}</div>
      <div class="whois-val">${esc(val)}</div>
    </div>`;
  });

  if (days !== null && days !== undefined) {
    html += `<div class="whois-item">
      <div class="whois-key">Days Until Expiry</div>
      <div class="whois-val ${expClass}">${days} days</div>
    </div>`;
  }
  html += `</div>`;

  if (ssl.san && ssl.san.length) {
    html += `<div style="margin-top:1rem">
      <div class="whois-key" style="margin-bottom:0.5rem">SUBJECT ALT NAMES (${ssl.san.length})</div>
      <div class="san-list">
        ${ssl.san.map(s => `<span class="san-badge">${esc(s)}</span>`).join('')}
      </div>
    </div>`;
  }

  el.innerHTML = html;
}

// ── Render: GeoIP ─────────────────────────────────
function renderGeoIP(data) {
  const el = document.getElementById('geoip-results');
  if (data.error) { el.innerHTML = `<div class="error-msg">${esc(data.error)}</div>`; return; }

  const geo = data.geo || {};
  const scIp = document.getElementById('sc-ip-val');
  if (scIp && data.ip) scIp.textContent = data.ip;

  if (geo.status === 'fail') {
    el.innerHTML = `<div class="error-msg">GeoIP lookup failed: ${esc(geo.message || 'Unknown error')}</div>`;
    return;
  }

  const flag = geo.countryCode ? `https://flagcdn.com/24x18/${geo.countryCode.toLowerCase()}.png` : '';

  let html = `<div class="geo-container">
    <div style="grid-column:1/-1">
      <div style="display:flex;align-items:center;gap:1rem;margin-bottom:1rem">
        ${flag ? `<img src="${flag}" alt="${esc(geo.country)}" style="height:24px;border-radius:2px">` : ''}
        <div class="geo-big">${esc(geo.country || '—')}</div>
        <div style="color:var(--text-dim);font-size:0.82rem">${esc(geo.countryCode || '')}</div>
      </div>
    </div>`;

  const geoFields = [
    ['IP Address', data.ip], ['City', geo.city], ['Region', geo.regionName],
    ['ISP', geo.isp], ['Organisation', geo.org], ['AS', geo.as],
    ['Timezone', geo.timezone],
    ['Latitude', geo.lat], ['Longitude', geo.lon],
  ];

  geoFields.forEach(([label, val]) => {
    if (!val) return;
    html += `<div class="geo-item">
      <div class="geo-key">${label}</div>
      <div class="geo-val">${esc(val)}</div>
    </div>`;
  });

  html += `</div>`;
  el.innerHTML = html;
}

// ── Copy panel text ───────────────────────────────
function copyPanel(id) {
  const el = document.getElementById(id + '-results') ||
             document.getElementById(id + 'ip-results') ||
             document.getElementById(id);
  if (!el) return;
  const text = el.innerText;
  navigator.clipboard.writeText(text).then(() => {
    const btn = event.target;
    btn.textContent = 'COPIED!';
    setTimeout(() => btn.textContent = 'COPY', 1500);
  });
}
