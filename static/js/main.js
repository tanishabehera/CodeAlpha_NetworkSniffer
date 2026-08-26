/* PacketScope dashboard logic
 * Polls the Flask backend for capture status and new packets, renders
 * the log table + inspector, and drives a small oscilloscope-style
 * "pulse" canvas that reacts to live packet rate (the page's signature
 * element).
 */

(() => {
  const $ = (sel) => document.querySelector(sel);

  const els = {
    ifaceSelect: $('#ifaceSelect'),
    filterInput: $('#filterInput'),
    startBtn: $('#startBtn'),
    stopBtn: $('#stopBtn'),
    clearBtn: $('#clearBtn'),
    downloadBtn: $('#downloadBtn'),
    autoscrollToggle: $('#autoscrollToggle'),
    errorBox: $('#errorBox'),
    privPill: $('#privPill'),
    privText: $('#privText'),
    runPill: $('#runPill'),
    runText: $('#runText'),
    statPackets: $('#statPackets'),
    statBytes: $('#statBytes'),
    statDuration: $('#statDuration'),
    statRate: $('#statRate'),
    protoBars: $('#protoBars'),
    logBody: $('#logBody'),
    detailBody: $('#detailBody'),
    pulseCanvas: $('#pulseCanvas'),
  };

  const PROTO_COLORS = {
    TCP: '#4FD1C5',
    UDP: '#F5A623',
    ICMP: '#C77DFF',
    ARP: '#6BCB77',
    IP: '#E6EDF3',
    IPv6: '#E6EDF3',
    OTHER: '#8AA0B4',
  };

  let sinceId = 0;
  let allPackets = [];
  let selectedId = null;
  let pollTimer = null;
  let lastPacketCount = 0;
  let pulseHistory = new Array(60).fill(0);
  let running = false;

  // ---------------------------------------------------------------------
  // Pulse canvas — an oscilloscope-style trace of recent packet rate.
  // ---------------------------------------------------------------------
  const ctx = els.pulseCanvas.getContext('2d');

  function drawPulse() {
    const w = els.pulseCanvas.width;
    const h = els.pulseCanvas.height;
    ctx.clearRect(0, 0, w, h);

    ctx.strokeStyle = 'rgba(79, 209, 197, 0.15)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(0, h / 2);
    ctx.lineTo(w, h / 2);
    ctx.stroke();

    const max = Math.max(1, ...pulseHistory);
    const step = w / (pulseHistory.length - 1);

    ctx.strokeStyle = '#4FD1C5';
    ctx.lineWidth = 1.6;
    ctx.shadowColor = 'rgba(79, 209, 197, 0.6)';
    ctx.shadowBlur = 6;
    ctx.beginPath();
    pulseHistory.forEach((v, i) => {
      const x = i * step;
      const y = h - (v / max) * (h - 6) - 3;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();
    ctx.shadowBlur = 0;
  }

  setInterval(() => {
    pulseHistory.shift();
    pulseHistory.push(running ? Math.max(0, lastPacketCount) : 0);
    lastPacketCount = 0;
    drawPulse();
  }, 400);

  // ---------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------
  function setError(msg) {
    if (!msg) {
      els.errorBox.hidden = true;
      els.errorBox.textContent = '';
      return;
    }
    els.errorBox.hidden = false;
    els.errorBox.textContent = msg;
  }

  function setRunningUI(isRunning) {
    running = isRunning;
    els.startBtn.disabled = isRunning;
    els.stopBtn.disabled = !isRunning;
    els.runPill.classList.toggle('live', isRunning);
    els.runPill.classList.toggle('ok', false);
    els.runText.textContent = isRunning ? 'capturing…' : 'idle';
  }

  function selectedProtocols() {
    return Array.from(document.querySelectorAll('.protocols input[type=checkbox]:checked'))
      .map((el) => el.value);
  }

  // ---------------------------------------------------------------------
  // API calls
  // ---------------------------------------------------------------------
  async function apiPost(url, body) {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || `Request to ${url} failed`);
    }
    return data;
  }

  async function refreshStatus() {
    try {
      const res = await fetch('/api/status');
      const data = await res.json();

      els.privPill.classList.toggle('ok', data.privileged);
      els.privPill.classList.toggle('warn', !data.privileged);
      els.privText.textContent = data.privileged
        ? 'privileged'
        : 'unprivileged — capture may fail';

      setRunningUI(data.running);

      const s = data.stats;
      els.statPackets.textContent = s.total_packets;
      els.statBytes.textContent = s.total_bytes_human;
      els.statDuration.textContent = `${s.elapsed_seconds}s`;
      const rate = s.elapsed_seconds > 0 ? (s.total_packets / s.elapsed_seconds) : 0;
      els.statRate.textContent = `${rate.toFixed(1)} pkt/s`;

      renderProtoBars(s.protocol_counts, s.total_packets);
    } catch (err) {
      // status polling failures are non-fatal; surfaced via console only
      console.error(err);
    }
  }

  function renderProtoBars(counts, total) {
    const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    if (entries.length === 0) {
      els.protoBars.innerHTML = '<p class="detail-empty">No traffic captured yet.</p>';
      return;
    }
    els.protoBars.innerHTML = entries.map(([proto, count]) => {
      const pct = total > 0 ? Math.max(4, Math.round((count / total) * 100)) : 0;
      const color = PROTO_COLORS[proto] || PROTO_COLORS.OTHER;
      return `
        <div class="proto-row">
          <span class="name">${proto}</span>
          <span class="bar-track"><span class="bar-fill" style="width:${pct}%;background:${color}"></span></span>
          <span class="count">${count}</span>
        </div>`;
    }).join('');
  }

  async function pollPackets() {
    try {
      const res = await fetch(`/api/packets?since=${sinceId}&limit=200`);
      const data = await res.json();
      if (data.packets && data.packets.length) {
        lastPacketCount += data.packets.length;
        data.packets.forEach((p) => {
          sinceId = Math.max(sinceId, p.id);
          allPackets.push(p);
        });
        if (allPackets.length > 1000) {
          allPackets = allPackets.slice(-1000);
        }
        renderNewRows(data.packets);
      }
    } catch (err) {
      console.error(err);
    }
  }

  // ---------------------------------------------------------------------
  // Rendering: log table
  // ---------------------------------------------------------------------
  function fmtEndpoint(ip, mac, port, label) {
    const addr = ip || mac || '—';
    return port ? `${addr}:${port}` : addr;
  }

  function renderNewRows(packets) {
    const emptyRow = els.logBody.querySelector('.empty-row');
    if (emptyRow) emptyRow.remove();

    const frag = document.createDocumentFragment();
    packets.forEach((p) => {
      const tr = document.createElement('tr');
      tr.dataset.id = p.id;

      const src = fmtEndpoint(p.src_ip, p.src_mac, p.src_port);
      const dst = fmtEndpoint(p.dst_ip, p.dst_mac, p.dst_port);
      const flagsOrTtl = p.tcp_flags ? `flags=${p.tcp_flags}` : (p.ttl != null ? `ttl=${p.ttl}` : '—');

      tr.innerHTML = `
        <td>${p.id}</td>
        <td>${p.timestamp.split(' ')[1] || p.timestamp}</td>
        <td><span class="proto-tag proto-${p.protocol}">${p.protocol}</span></td>
        <td>${src}</td>
        <td class="arrow">→</td>
        <td>${dst}</td>
        <td>${p.length}</td>
        <td>${flagsOrTtl}</td>
      `;
      tr.addEventListener('click', () => selectPacket(p.id));
      frag.appendChild(tr);
    });

    els.logBody.appendChild(frag);

    // Cap DOM rows to keep things snappy.
    while (els.logBody.children.length > 500) {
      els.logBody.removeChild(els.logBody.firstChild);
    }

    if (els.autoscrollToggle.checked) {
      const wrap = document.querySelector('.log-table-wrap');
      wrap.scrollTop = wrap.scrollHeight;
    }
  }

  function selectPacket(id) {
    selectedId = id;
    document.querySelectorAll('.log-table tbody tr').forEach((tr) => {
      tr.classList.toggle('selected', Number(tr.dataset.id) === id);
    });
    const packet = allPackets.find((p) => p.id === id);
    if (packet) renderDetail(packet);
  }

  function row(k, v) {
    if (v === null || v === undefined || v === '') return '';
    return `<div class="detail-row"><span class="k">${k}</span><span class="v">${v}</span></div>`;
  }

  function renderDetail(p) {
    let html = '';
    html += row('Packet #', p.id);
    html += row('Timestamp', p.timestamp);
    html += row('Protocol', p.protocol);
    html += row('Length', `${p.length} bytes`);
    html += row('Src MAC', p.src_mac);
    html += row('Dst MAC', p.dst_mac);
    html += row('Src IP', p.src_ip);
    html += row('Dst IP', p.dst_ip);
    html += row('Src Port', p.src_port_label || p.src_port);
    html += row('Dst Port', p.dst_port_label || p.dst_port);
    html += row('TTL', p.ttl);
    html += row('TCP Flags', p.tcp_flags);
    html += row('ICMP Type', p.icmp_type);
    html += row('ARP Op', p.arp_op);
    html += row('Summary', p.summary);

    if (p.payload) {
      html += `
        <div class="payload-box">
          <h3>Payload preview (${p.payload.length} bytes captured)</h3>
          <pre class="payload-hex">${p.payload.hex}</pre>
          <pre class="payload-ascii">${escapeHtml(p.payload.ascii)}</pre>
        </div>`;
    }

    els.detailBody.innerHTML = html;
  }

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  // ---------------------------------------------------------------------
  // Controls
  // ---------------------------------------------------------------------
  els.startBtn.addEventListener('click', async () => {
    setError(null);
    try {
      await apiPost('/api/start', {
        iface: els.ifaceSelect.value || null,
        filter: els.filterInput.value.trim() || null,
        protocols: selectedProtocols(),
      });
      setRunningUI(true);
    } catch (err) {
      setError(err.message);
    }
  });

  els.stopBtn.addEventListener('click', async () => {
    setError(null);
    try {
      await apiPost('/api/stop');
      setRunningUI(false);
    } catch (err) {
      setError(err.message);
    }
  });

  els.clearBtn.addEventListener('click', async () => {
    setError(null);
    try {
      await apiPost('/api/clear');
      allPackets = [];
      sinceId = 0;
      selectedId = null;
      els.logBody.innerHTML = '<tr class="empty-row"><td colspan="8">No packets yet. Configure a filter and press Start capture.</td></tr>';
      els.detailBody.innerHTML = '<p class="detail-empty">Select a packet from the log to inspect its payload.</p>';
    } catch (err) {
      setError(err.message);
    }
  });

  els.downloadBtn.addEventListener('click', () => {
    const blob = new Blob([JSON.stringify(allPackets, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `packetscope-capture-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  // ---------------------------------------------------------------------
  // Boot
  // ---------------------------------------------------------------------
  drawPulse();
  refreshStatus();
  pollPackets();
  pollTimer = setInterval(() => {
    refreshStatus();
    pollPackets();
  }, 1000);
})();
