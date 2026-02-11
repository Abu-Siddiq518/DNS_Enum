/* =============================================
   DOMAIN RECON — AI Features v3
   Chat + Report + Structured PDF Export
   ============================================= */

window.currentScanData = {};

/* ================================================
   MARKDOWN RENDERER
   ================================================ */
function renderMarkdown(md) {
  if (!md) return '';
  return md
    .replace(/```[\w]*\n?([\s\S]*?)```/g, '<pre><code>$1</code></pre>')
    .replace(/^#### (.+)$/gm, '<h4>$1</h4>')
    .replace(/^### (.+)$/gm,  '<h3>$1</h3>')
    .replace(/^## (.+)$/gm,   '<h2>$1</h2>')
    .replace(/^# (.+)$/gm,    '<h1>$1</h1>')
    .replace(/^---+$/gm, '<hr>')
    .replace(/\*\*\*(.+?)\*\*\*/g, '<strong><em>$1</em></strong>')
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/__(.+?)__/g, '<strong>$1</strong>')
    .replace(/\*([^*\n]+)\*/g, '<em>$1</em>')
    .replace(/_([^_\n]+)_/g, '<em>$1</em>')
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/^> (.+)$/gm, '<blockquote>$1</blockquote>')
    .replace(/(\|.+\|\n)+/g, m => convertMdTable(m))
    .replace(/^[\*\-] (.+)$/gm, '<li>$1</li>')
    .replace(/(<li>.*<\/li>\n?)+/g, m => `<ul>${m}</ul>`)
    .replace(/^\d+\. (.+)$/gm, '<li class="ol-item">$1</li>')
    .replace(/(<li class="ol-item">[\s\S]*?<\/li>\n?)+/g, m => `<ol>${m.replace(/ class="ol-item"/g, '')}</ol>`)
    .replace(/^(?!<[a-zA-Z\/])(.+)$/gm, '<p>$1</p>');
}

function convertMdTable(block) {
  const rows = block.trim().split('\n').filter(r => r.trim());
  let html = '<table>', headerDone = false;
  rows.forEach(row => {
    if (/^[\|\s\-:]+$/.test(row)) return;
    const cells = row.split('|').map(c => c.trim()).filter(Boolean);
    if (!headerDone) {
      html += '<thead><tr>' + cells.map(c => `<th>${c}</th>`).join('') + '</tr></thead><tbody>';
      headerDone = true;
    } else {
      html += '<tr>' + cells.map(c => `<td>${c}</td>`).join('') + '</tr>';
    }
  });
  return html + (headerDone ? '</tbody>' : '') + '</table>';
}

function renderChatMd(text) {
  return text
    .replace(/```[\w]*\n?([\s\S]*?)```/g, '<pre><code>$1</code></pre>')
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/^#{1,4} (.+)$/gm, '<strong>$1</strong>')
    .replace(/^[\*\-] (.+)$/gm, '<li>$1</li>')
    .replace(/(<li>.*<\/li>\n?)+/g, m => `<ul>${m}</ul>`)
    .replace(/^\d+\. (.+)$/gm, '<li>$1</li>')
    .replace(/(<li>.*<\/li>\n?)+/g, m => `<ol>${m}</ol>`)
    .replace(/\n{2,}/g, '<br><br>')
    .replace(/\n/g, '<br>');
}

function esc(str) {
  return String(str)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

/* ================================================
   MODAL HELPERS
   ================================================ */
function closeModal(id) {
  document.getElementById(id).classList.add('hidden');
}
document.addEventListener('click', e => {
  if (e.target.classList.contains('modal-overlay')) e.target.classList.add('hidden');
});

/* ================================================
   SSE STREAM HELPER
   ================================================ */
async function streamSSE(url, body, onDelta, onDone, onError) {
  try {
    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    if (!resp.ok) {
      let msg = 'Request failed';
      try { const j = await resp.json(); msg = j.error || msg; } catch {}
      onError(msg); return;
    }
    const reader  = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop();
      for (const line of lines) {
        if (!line.startsWith('data: ')) continue;
        const payload = line.slice(6).trim();
        if (payload === '[DONE]') { onDone(); return; }
        try { const o = JSON.parse(payload); if (o.delta) onDelta(o.delta); } catch {}
      }
    }
    onDone();
  } catch (err) { onError(err.message); }
}

/* ================================================
   REPORT GENERATION
   ================================================ */
let reportMarkdownRaw = '';

function openReport() {
  document.getElementById('report-modal').classList.remove('hidden');
  const content = document.getElementById('report-content');
  if (content.innerHTML.trim() && window._reportDomain === (window.currentScanData.domain || '')) return;
  if (!window.currentScanData?.domain) {
    content.innerHTML = '<div class="error-msg">Please run a scan first before generating a report.</div>';
    return;
  }
  generateReport();
}

function generateReport() {
  const spinner = document.getElementById('report-spinner');
  const content = document.getElementById('report-content');
  spinner.classList.remove('hidden');
  content.innerHTML = '';
  reportMarkdownRaw = '';
  streamSSE('/api/report', { scan_data: window.currentScanData },
    delta => {
      reportMarkdownRaw += delta;
      content.innerHTML = renderMarkdown(reportMarkdownRaw);
      document.getElementById('report-body').scrollTop = 99999;
    },
    () => {
      spinner.classList.add('hidden');
      window._reportDomain = window.currentScanData.domain;
    },
    err => {
      spinner.classList.add('hidden');
      content.innerHTML = `<div class="error-msg">Report generation failed: ${esc(err)}</div>`;
    }
  );
}

/* -- Download Markdown -------------------------------- */
function downloadReport() {
  if (!reportMarkdownRaw) { alert('Generate the report first.'); return; }
  const domain = window.currentScanData?.domain || 'domain';
  const ts     = new Date().toISOString().slice(0, 10);
  const a = Object.assign(document.createElement('a'), {
    href: URL.createObjectURL(new Blob([reportMarkdownRaw], { type: 'text/markdown' })),
    download: `recon-report-${domain}-${ts}.md`
  });
  a.click();
}

function copyReport() {
  if (!reportMarkdownRaw) return;
  navigator.clipboard.writeText(reportMarkdownRaw).then(() => {
    const btns = document.querySelectorAll('#report-modal .modal-icon-btn');
    if (btns[2]) {
      btns[2].style.color = 'var(--accent2)';
      setTimeout(() => btns[2].style.color = '', 1500);
    }
  });
}

/* ================================================
   PDF EXPORT — clean white A4 professional PDF
   ================================================ */
async function downloadPDF() {
  if (!reportMarkdownRaw) { alert('Generate the report first.'); return; }

  const domain = window.currentScanData?.domain || 'domain';
  const ts     = new Date().toISOString().slice(0, 10);
  const tsFull = new Date().toLocaleString();

  const pdfBtn   = document.querySelector('.pdf-btn');
  const origHTML = pdfBtn.innerHTML;
  pdfBtn.innerHTML = '<span style="font-size:0.68rem;letter-spacing:0">Building PDF...</span>';
  pdfBtn.style.pointerEvents = 'none';
  pdfBtn.style.opacity = '0.6';

  try {
    const renderTarget = document.getElementById('pdf-render-target');
    renderTarget.innerHTML = buildPDFHTML(reportMarkdownRaw, domain, tsFull);

    // Wait for fonts / layout
    await new Promise(r => setTimeout(r, 200));

    const { jsPDF } = window.jspdf;
    const pdf = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });

    const pdfWidth  = pdf.internal.pageSize.getWidth();   // 595.28pt
    const pdfHeight = pdf.internal.pageSize.getHeight();  // 841.89pt

    // Scale factor: 794px container maps to 595pt
    const scalePx = 794;
    const ratio   = pdfWidth / scalePx;

    // How many px on-screen = 1 page height in PDF
    const pageHeightPx = pdfHeight / ratio;
    const totalHeightPx = renderTarget.scrollHeight;
    const totalPages    = Math.ceil(totalHeightPx / pageHeightPx);

    for (let i = 0; i < totalPages; i++) {
      if (i > 0) pdf.addPage();

      const clipY  = Math.round(i * pageHeightPx);
      const clipH  = Math.min(Math.round(pageHeightPx), totalHeightPx - clipY);

      const canvas = await html2canvas(renderTarget, {
        scale:       2.5,
        useCORS:     true,
        backgroundColor: '#ffffff',
        y:      clipY,
        height: clipH,
        width:  scalePx,
        windowWidth:  scalePx,
        windowHeight: clipH,
        logging: false
      });

      const imgData = canvas.toDataURL('image/jpeg', 0.95);
      const imgH    = (canvas.height / canvas.width) * pdfWidth;
      pdf.addImage(imgData, 'JPEG', 0, 0, pdfWidth, imgH, '', 'FAST');
    }

    pdf.save(`recon-report-${domain}-${ts}.pdf`);

  } catch (err) {
    console.error('PDF error:', err);
    alert('PDF generation failed: ' + err.message);
  } finally {
    document.getElementById('pdf-render-target').innerHTML = '';
    pdfBtn.innerHTML      = origHTML;
    pdfBtn.style.pointerEvents = '';
    pdfBtn.style.opacity  = '';
  }
}

/* -- PDF HTML builder --------------------------------- */
function buildPDFHTML(markdown, domain, ts) {
  const bodyHtml = renderMarkdown(markdown);

  return `<!DOCTYPE html><html><head><meta charset="UTF-8">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Inter',Arial,sans-serif;font-size:11pt;color:#1a1a2e;background:#fff;width:794px;line-height:1.6}

/* Cover */
.pdf-cover{background:linear-gradient(135deg,#0f172a 0%,#1e3a5f 55%,#0f172a 100%);padding:36pt 48pt 28pt;color:#fff}
.pdf-badge{display:inline-block;background:rgba(255,60,60,.18);border:1px solid rgba(255,80,80,.4);color:#ff8080;font-size:7pt;letter-spacing:.14em;padding:3px 10px;border-radius:3px;margin-bottom:14px;font-weight:700;text-transform:uppercase}
.pdf-title{font-size:22pt;font-weight:700;color:#e2f0ff;letter-spacing:-.01em;line-height:1.2;margin-bottom:6px}
.pdf-domain{font-family:'JetBrains Mono',monospace;font-size:14pt;color:#00d4ff;font-weight:500;margin-bottom:20px}
.pdf-meta{display:flex;gap:32px}
.pdf-meta-item{}
.pdf-meta-label{font-size:6.5pt;letter-spacing:.12em;color:#607080;text-transform:uppercase}
.pdf-meta-value{font-size:9pt;color:#c0d8e8;margin-top:2px}
.pdf-accent-bar{height:3px;background:linear-gradient(90deg,#00d4ff,#00ff9d 50%,transparent)}

/* Content */
.pdf-body{padding:32pt 48pt 40pt}
h1{font-size:18pt;font-weight:700;color:#0f172a;margin:24pt 0 9pt;border-bottom:2pt solid #e2e8f0;padding-bottom:6pt;display:none}
h2{font-size:12.5pt;font-weight:700;color:#1e3a5f;margin:20pt 0 7pt;padding:6pt 12pt;border-left:3.5pt solid #00d4ff;background:#f0f9ff;border-radius:0 3px 3px 0}
h3{font-size:11pt;font-weight:600;color:#1e3a5f;margin:13pt 0 5pt}
h4{font-size:10pt;font-weight:600;color:#475569;margin:9pt 0 4pt}
p{line-height:1.75;margin-bottom:8pt;color:#334155}
ul,ol{padding-left:18pt;margin:5pt 0 9pt}
li{line-height:1.7;margin-bottom:3pt;color:#334155}
strong{color:#0f172a;font-weight:700}
em{font-style:italic;color:#475569}
code{font-family:'JetBrains Mono',monospace;font-size:8.5pt;background:#f1f5f9;color:#0f766e;padding:1px 5px;border-radius:3px;border:1px solid #e2e8f0}
pre{background:#0f172a;color:#94a3b8;font-family:'JetBrains Mono',monospace;font-size:8pt;padding:12pt;border-radius:5px;margin:8pt 0;overflow:hidden;line-height:1.6}
pre code{background:none;border:none;color:inherit;padding:0;font-size:inherit}
table{width:100%;border-collapse:collapse;margin:10pt 0 14pt;font-size:9pt}
thead{background:#0f172a}
th{padding:7pt 10pt;text-align:left;font-weight:600;font-size:8pt;letter-spacing:.06em;color:#e2f0ff;text-transform:uppercase}
td{padding:6pt 10pt;border-bottom:1pt solid #e2e8f0;color:#334155;vertical-align:top;line-height:1.5}
tr:nth-child(even) td{background:#f8fafc}
tr:last-child td{border-bottom:none}
blockquote{border-left:3pt solid #00d4ff;padding:8pt 14pt;background:#f0f9ff;margin:8pt 0;color:#475569;font-style:italic;border-radius:0 4px 4px 0}
hr{border:none;border-top:1pt solid #e2e8f0;margin:16pt 0}

/* Severity in tables */
td:first-child ~ td { } /* second col and after */

/* Footer */
.pdf-footer{background:#f8fafc;border-top:1pt solid #e2e8f0;padding:10pt 48pt;font-size:7.5pt;color:#94a3b8;display:flex;justify-content:space-between;align-items:center}
.pdf-footer-logo{font-weight:700;color:#0f172a;font-size:8.5pt;letter-spacing:.08em}
</style></head><body>

<div class="pdf-cover">
  <div class="pdf-badge">&#x1F512; Confidential — Authorized Use Only</div>
  <div class="pdf-title">Domain Reconnaissance Report</div>
  <div class="pdf-domain">${esc(domain)}</div>
  <div class="pdf-meta">
    <div class="pdf-meta-item"><div class="pdf-meta-label">Generated</div><div class="pdf-meta-value">${esc(ts)}</div></div>
    <div class="pdf-meta-item"><div class="pdf-meta-label">Target Domain</div><div class="pdf-meta-value">${esc(domain)}</div></div>
    <div class="pdf-meta-item"><div class="pdf-meta-label">Tool</div><div class="pdf-meta-value">DomainRecon Suite</div></div>
  </div>
</div>
<div class="pdf-accent-bar"></div>

<div class="pdf-body">${bodyHtml}</div>

<div class="pdf-footer">
  <span class="pdf-footer-logo">[ DOMAIN RECON ]</span>
  <span>Generated: ${esc(ts)} &nbsp;·&nbsp; Target: ${esc(domain)} &nbsp;·&nbsp; CONFIDENTIAL</span>
</div>

</body></html>`;
}

/* ================================================
   CHAT
   ================================================ */
let chatHistory  = [];
let chatStreaming = false;

function openChat() {
  document.getElementById('chat-modal').classList.remove('hidden');
  setTimeout(() => document.getElementById('chat-input').focus(), 100);
}

function clearChat() {
  chatHistory = [];
  document.getElementById('chat-messages').innerHTML = `
    <div class="chat-msg ai">
      <div class="msg-avatar">AI</div>
      <div class="msg-bubble">Chat cleared. Ask me anything about your scan results.</div>
    </div>`;
  document.getElementById('chat-suggestions').style.display = 'flex';
}

function appendChatMsg(role, htmlContent, liveId) {
  const msgs = document.getElementById('chat-messages');
  const div  = document.createElement('div');
  div.className = `chat-msg ${role}`;
  if (liveId) div.id = liveId;
  if (role === 'user') {
    div.innerHTML = `<div class="msg-avatar">YOU</div><div class="msg-bubble">${htmlContent}</div>`;
  } else {
    const bubbleId = liveId ? `id="${liveId}-bubble"` : '';
    div.innerHTML  = `<div class="msg-avatar">AI</div><div class="msg-bubble" ${bubbleId}>${htmlContent}</div>`;
  }
  msgs.appendChild(div);
  msgs.scrollTop = msgs.scrollHeight;
  return div;
}

function removeEl(id) { const e = document.getElementById(id); if (e) e.remove(); }

function sendSuggestion(btn) {
  document.getElementById('chat-suggestions').style.display = 'none';
  document.getElementById('chat-input').value = btn.textContent.trim();
  sendChat();
}

async function sendChat() {
  if (chatStreaming) return;
  const input = document.getElementById('chat-input');
  const msg   = input.value.trim();
  if (!msg) return;

  input.value  = '';
  chatStreaming = true;
  document.getElementById('chat-send-btn').disabled = true;
  document.getElementById('chat-suggestions').style.display = 'none';

  appendChatMsg('user', esc(msg).replace(/\n/g, '<br>'));
  chatHistory.push({ role: 'user', content: msg });

  // Typing indicator
  const typingDiv = document.createElement('div');
  typingDiv.className = 'chat-msg ai chat-typing';
  typingDiv.id = 'typing-indicator';
  typingDiv.innerHTML = `<div class="msg-avatar">AI</div><div class="msg-bubble"><span class="typing-dot"></span><span class="typing-dot"></span><span class="typing-dot"></span></div>`;
  document.getElementById('chat-messages').appendChild(typingDiv);
  document.getElementById('chat-messages').scrollTop = 99999;

  let aiText     = '';
  let liveCreated = false;

  streamSSE(
    '/api/chat',
    { message: msg, history: chatHistory.slice(-20), scan_data: window.currentScanData || {} },

    delta => {
      aiText += delta;
      if (!liveCreated) {
        removeEl('typing-indicator');
        appendChatMsg('ai', '', 'ai-live');
        liveCreated = true;
      }
      const bubble = document.getElementById('ai-live-bubble');
      if (bubble) {
        bubble.innerHTML = renderChatMd(aiText);
        document.getElementById('chat-messages').scrollTop = 99999;
      }
    },

    () => {
      removeEl('typing-indicator');
      // Finalize live bubble
      const liveBubble = document.getElementById('ai-live-bubble');
      if (liveBubble) {
        liveBubble.innerHTML = renderChatMd(aiText);
        liveBubble.removeAttribute('id');
        const liveMsg = document.getElementById('ai-live');
        if (liveMsg) liveMsg.removeAttribute('id');
      } else if (!liveCreated && aiText) {
        appendChatMsg('ai', renderChatMd(aiText));
      }
      if (aiText) chatHistory.push({ role: 'assistant', content: aiText });
      chatStreaming = false;
      document.getElementById('chat-send-btn').disabled = false;
      document.getElementById('chat-input').focus();
    },

    err => {
      removeEl('typing-indicator');
      removeEl('ai-live');
      appendChatMsg('ai', `<span style="color:var(--danger)">⚠ Error: ${esc(err)}</span>`);
      chatStreaming = false;
      document.getElementById('chat-send-btn').disabled = false;
    }
  );
}

/* ================================================
   HOOK: called by app.js after scan completes
   ================================================ */
window.onScanComplete = function(scanData) {
  window.currentScanData = scanData;
  window._reportDomain   = null;
  document.getElementById('action-bar').classList.remove('hidden');
};
