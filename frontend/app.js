// Dashboard: talks to the local backend only. Email text is sent to
// /api/analyze on localhost; nothing is sent to any third party by this
// page. URLs in results are rendered as text, never as <a href>.
(function () {
  const $ = (id) => document.getElementById(id);
  let lastReport = null;

  function showError(msg) {
    const el = $('error');
    el.textContent = msg;
    el.classList.remove('hidden');
  }
  function clearError() { $('error').classList.add('hidden'); }

  fetch('/api/health').then(r => r.json()).then(d => {
    $('health').textContent = 'Server OK · online geo: ' + (d.online_geo ? 'on' : 'off');
  }).catch(() => { $('health').textContent = 'Server unreachable — start it with: python3 backend/server.py'; });

  $('file').addEventListener('change', async (e) => {
    const f = e.target.files[0];
    if (f) $('raw').value = await f.text();
  });
  $('clear').addEventListener('click', () => { $('raw').value = ''; $('results').classList.add('hidden'); });
  async function loadSample(name) {
    const r = await fetch('/api/sample?name=' + name);
    $('raw').value = await r.text();
  }
  $('samplePhish').addEventListener('click', () => loadSample('phishing'));
  $('sampleLegit').addEventListener('click', () => loadSample('legit'));

  function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

  $('analyze').addEventListener('click', async () => {
    clearError();
    const raw = $('raw').value;
    if (!raw.trim()) { showError('Paste an email or load a sample first.'); return; }
    $('analyze').disabled = true;
    try {
      const r = await fetch('/api/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ raw }) });
      const report = await r.json();
      if (!r.ok) throw new Error(report.error || 'Analysis failed');
      lastReport = report;
      render(report);
    } catch (e) {
      showError('Analysis failed: ' + e.message + ' — is the server running? (python3 backend/server.py)');
    } finally {
      $('analyze').disabled = false;
    }
  });

  function render(report) {
    $('results').classList.remove('hidden');
    const v = $('verdict');
    v.textContent = report.verdict + ' — ' + report.score + '/100';
    v.className = 'badge ' + report.verdict;
    $('caseId').textContent = report.case_id;
    const bar = $('scorebar');
    bar.className = 'scorebar ' + (report.verdict === 'SAFE' ? 'safe' : report.verdict === 'SUSPICIOUS' ? 'suspicious' : '');
    bar.querySelector('div').style.width = report.score + '%';
    $('scoreText').textContent = 'Threat score ' + report.score + '/100 · top signals: ' +
      (report.threat.contributions.slice(0, 3).map(c => c.feature).join(', ') || 'none');
    $('doNotOpen').classList.toggle('hidden', !report.do_not_open);
    $('senderLine').textContent = `From: ${report.sender.name} <${report.sender.address}> · Reply-To: ${report.sender.reply_to || '—'}`;
    $('authLine').textContent = `SPF=${report.auth.spf} · DKIM=${report.auth.dkim} · DMARC=${report.auth.dmarc} · SHA-256: ${report.raw_sha256}`;
    $('reasons').innerHTML = report.threat.reasons.length
      ? report.threat.reasons.map(r => `<li><strong>[${esc(r.category)}]</strong> ${esc(r.message)} <span class="mono muted">${esc(r.evidence)}</span></li>`).join('')
      : '<li>No strong threat signals found.</li>';
    $('recs').innerHTML = report.threat.recommendations.map(r => `<li>${esc(r)}</li>`).join('');
    $('timeline').innerHTML = report.timeline.map(t => {
      const loc = (t.lat != null && t.lon != null)
        ? `<a href="https://www.openstreetmap.org/?mlat=${t.lat}&mlon=${t.lon}#map=6/${t.lat}/${t.lon}" target="_blank" rel="noopener">${esc(t.location)}</a>`
        : esc(t.location);
      return `<tr><td>${t.step}</td><td class="mono">${esc(t.from)} → ${esc(t.by)}</td><td class="mono">${esc(t.ip)}</td><td>${loc}</td><td class="mono">${esc(t.date || '')}</td></tr>`;
    }).join('') || '<tr><td colspan="5">No Received hops found.</td></tr>';
    $('originLine').textContent = report.origin_ip
      ? `Earliest sender IP: ${report.origin_ip} — ${report.origin_location || 'location unknown'}`
      : 'Earliest sender IP: unknown';
    $('iocs').innerHTML = report.iocs.map(i => `<tr><td>${esc(i.type)}</td><td class="mono">${esc(i.value)}</td><td>${esc(i.source)}</td></tr>`).join('') || '<tr><td colspan="3">No IOCs found.</td></tr>';
    $('chain').textContent = report.evidence_chain.map(e => `${e.kind}\n  content: ${e.content_sha256}\n  chain:   ${e.chain_sha256}`).join('\n');
    $('links').innerHTML = report.links.length
      ? report.links.map(l => `<li class="mono">text: ${esc(l.text)} · href (text only): ${esc(l.href)}</li>`).join('')
      : '<li>No links found.</li>';
    document.querySelector('#results').scrollIntoView({ behavior: 'smooth' });
  }

  function download(name, content, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([content], { type }));
    a.download = name;
    a.click();
    URL.revokeObjectURL(a.href);
  }
  $('dlJson').addEventListener('click', () => {
    if (!lastReport) return;
    download(lastReport.case_id + '.json', JSON.stringify(lastReport, null, 2), 'application/json');
  });
  $('dlMd').addEventListener('click', async () => {
    if (!lastReport) return;
    const r = await fetch('/api/report.md', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ raw: $('raw').value }) });
    download(lastReport.case_id + '.md', await r.text(), 'text/markdown');
  });
})();
