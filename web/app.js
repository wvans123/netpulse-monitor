import {
  drawTimeSeriesChart,
  escapeHtml,
  formatBytes,
  formatRate,
  formatTime,
} from './charts.js';
import { SankeyFlowRenderer } from './flow.js';
import { renderPacketInspector } from './inspector.js';

const state = {
  tab: 'egress',
  hwDrawerOpen: false,
  status: null,
  system: null,
  history: [],
  egress: null,
  anomalies: null,
  flow: null,
  egressWindow: 300,
  auditWindow: 300,
  flowDirection: 'out',
  packets: [],
  selectedPacketId: null,
  procSort: 'cpu',
  hintDismissed: false,
  filters: {
    direction: 'out',
    protocol: '',
    search: '',
    process: '',
    pid: 0,
    minSize: 0,
  },
};

const $ = (id) => document.getElementById(id);

let sankeyMain = null;
let eventSource = null;

function init() {
  initTheme();
  bindNavigation();
  bindControls();
  bindTargetModal();
  initSankey();
  bootstrapData();
  connectSSE();

  // Refresh egress, flow, and audit periodically (lightweight 2.5s cadence)
  setInterval(() => {
    if (state.tab === 'egress') {
      fetchEgress();
      fetchFlow();
      fetchAnomalies();
    } else if (state.tab === 'audit') {
      fetchAnomalies();
    }
  }, 2500);

  window.addEventListener('resize', () => {
    if (state.hwDrawerOpen) renderHardwareChart();
    if (sankeyMain) { sankeyMain.computeLayout(); sankeyMain.render(); }
  });
}

function initTheme() {
  if (localStorage.getItem('netpulse-theme') === 'light') {
    document.body.classList.add('theme-light');
  }
  $('btnTheme').addEventListener('click', () => {
    const isLight = document.body.classList.toggle('theme-light');
    localStorage.setItem('netpulse-theme', isLight ? 'light' : 'dark');
    if (sankeyMain) sankeyMain.render();
    if (state.hwDrawerOpen) renderHardwareChart();
  });
}

function initSankey() {
  sankeyMain = new SankeyFlowRenderer($('sankeyMain'), $('sankeyTooltip'), (node) => {
    if (node.col === 0) jumpToPacketsWithFilter({ process: node.label, pid: node.pid || 0, search: '' });
    else jumpToPacketsWithFilter({ search: node.label, process: '', pid: 0 });
  });
}

function bindNavigation() {
  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });
  $('statAuditBox').addEventListener('click', () => switchTab('audit'));
}

function switchTab(tab) {
  state.tab = tab;
  document.querySelectorAll('.nav-tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
  document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${tab}`));

  requestAnimationFrame(() => {
    if (tab === 'egress') {
      fetchEgress();
      fetchFlow();
      if (sankeyMain) sankeyMain.setData(state.flow);
    } else if (tab === 'audit') {
      fetchAnomalies();
    } else if (tab === 'packets') {
      fetchPackets();
    }
  });
}

function bindControls() {
  $('btnToggleHwDrawer').addEventListener('click', () => {
    state.hwDrawerOpen = !state.hwDrawerOpen;
    $('hwDrawer').classList.toggle('hidden', !state.hwDrawerOpen);
    $('btnToggleHwDrawer').textContent = state.hwDrawerOpen ? '收起硬件详情 ▴' : '硬件详情 / Top 进程 ▾';
    if (state.hwDrawerOpen) {
      requestAnimationFrame(() => {
        renderHardwareChart();
        renderHardwareProcs();
      });
    }
  });

  $('procSortChips').querySelectorAll('.seg').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.procSort = btn.dataset.sort;
      $('procSortChips').querySelectorAll('.seg').forEach((b) => b.classList.toggle('active', b === btn));
      renderHardwareProcs();
    });
  });

  $('btnPause').addEventListener('click', async () => {
    const paused = state.status?.paused;
    const res = await fetch(paused ? '/api/capture/resume' : '/api/capture/pause', { method: 'POST' });
    if (res.ok) updateStatus(await res.json());
  });

  $('btnClear').addEventListener('click', async () => {
    const res = await fetch('/api/capture/clear', { method: 'POST' });
    if (res.ok) {
      state.packets = [];
      state.selectedPacketId = null;
      updateStatus(await res.json());
      renderPacketTable();
      renderPacketInspector($('inspectorBody'), null);
      fetchEgress();
      fetchFlow();
      fetchAnomalies();
    }
  });

  $('ifaceSelect').addEventListener('change', async (e) => {
    const res = await fetch('/api/capture/interface', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ interface: e.target.value }),
    });
    if (res.ok) updateStatus(await res.json());
  });

  // Export
  $('btnExportMenu').addEventListener('click', (e) => {
    e.stopPropagation();
    $('exportMenu').classList.toggle('hidden');
  });
  document.addEventListener('click', () => $('exportMenu').classList.add('hidden'));

  const buildFilterQS = () => {
    const p = new URLSearchParams();
    if (state.filters.direction) p.set('direction', state.filters.direction);
    if (state.filters.protocol) p.set('protocol', state.filters.protocol);
    if (state.filters.search) p.set('search', state.filters.search);
    if (state.filters.process) p.set('process', state.filters.process);
    if (state.filters.pid) p.set('pid', String(state.filters.pid));
    if (state.filters.minSize) p.set('minSize', String(state.filters.minSize));
    return p.toString();
  };
  $('btnExportPcap').addEventListener('click', () => { window.location.href = '/api/export/pcap?' + buildFilterQS(); });
  $('btnExportJson').addEventListener('click', () => { window.location.href = '/api/export/json?' + buildFilterQS(); });

  // Settings
  $('btnSettings').addEventListener('click', (e) => {
    e.stopPropagation();
    $('settingsModal').classList.toggle('hidden');
  });
  $('btnCloseSettings').addEventListener('click', () => $('settingsModal').classList.add('hidden'));
  $('btnDismissHint').addEventListener('click', () => {
    state.hintDismissed = true;
    $('hintBanner').classList.add('hidden');
  });

  const saveSettings = async () => {
    const res = await fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        hideSelfTraffic: $('optHideSelf').checked,
        enableOnlineGeo: $('optOnlineGeo').checked,
        defaultDirection: state.filters.direction || 'out',
      }),
    });
    if (res.ok) updateStatus(await res.json());
  };
  $('optHideSelf').addEventListener('change', saveSettings);
  $('optOnlineGeo').addEventListener('change', saveSettings);

  // Window switchers
  $('egressWinChips').querySelectorAll('.seg').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.egressWindow = Number(btn.dataset.win) || 300;
      $('egressWinChips').querySelectorAll('.seg').forEach((b) => b.classList.toggle('active', b === btn));
      fetchEgress();
      fetchFlow();
    });
  });

  $('flowDirChips').querySelectorAll('.seg').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.flowDirection = btn.dataset.dir;
      $('flowDirChips').querySelectorAll('.seg').forEach((b) => b.classList.toggle('active', b === btn));
      fetchFlow();
    });
  });

  $('auditWinChips').querySelectorAll('.seg').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.auditWindow = Number(btn.dataset.win) || 300;
      $('auditWinChips').querySelectorAll('.seg').forEach((b) => b.classList.toggle('active', b === btn));
      fetchAnomalies();
    });
  });

  // Packet filters
  $('pktDirChips').querySelectorAll('.seg').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.filters.direction = btn.dataset.dir;
      syncPacketFilterUI();
      fetchPackets();
    });
  });
  $('pktProtoChips').querySelectorAll('.seg').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.filters.protocol = btn.dataset.proto;
      syncPacketFilterUI();
      fetchPackets();
    });
  });
  $('pktMinSize').addEventListener('change', (e) => {
    state.filters.minSize = Number(e.target.value) || 0;
    syncPacketFilterUI();
    fetchPackets();
  });
  let searchTimer = null;
  $('pktSearch').addEventListener('input', (e) => {
    state.filters.search = e.target.value.trim();
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      syncPacketFilterUI();
      fetchPackets();
    }, 180);
  });
  $('btnResetFilters').addEventListener('click', () => {
    state.filters = { direction: 'out', protocol: '', search: '', process: '', pid: 0, minSize: 0 };
    syncPacketFilterUI();
    fetchPackets();
  });
  $('btnCloseInspector').addEventListener('click', () => {
    state.selectedPacketId = null;
    renderPacketInspector($('inspectorBody'), null);
    renderPacketTable();
  });
}

function bindTargetModal() {
  const openModal = (target = null) => {
    $('targetModalTitle').textContent = target ? `编辑追踪规则 · ${target.name}` : '添加重点追踪目标';
    $('tfId').value = target?.id || '';
    $('tfName').value = target?.name || '';
    $('tfHosts').value = (target?.hosts || []).join(', ');
    $('tfPorts').value = (target?.ports || []).join(', ');
    $('tfProcs').value = (target?.processes || []).join(', ');
    $('tfDesc').value = target?.description || '';
    $('btnDeleteTarget').classList.toggle('hidden', !target || target.id === 'ferry-server');
    $('targetModalBackdrop').classList.remove('hidden');
  };
  const closeModal = () => $('targetModalBackdrop').classList.add('hidden');

  window.__openTargetModal = openModal;
  $('btnAddTarget').addEventListener('click', () => openModal(null));
  $('btnCloseTargetModal').addEventListener('click', closeModal);
  $('btnCancelTarget').addEventListener('click', closeModal);
  $('targetModalBackdrop').addEventListener('click', (e) => {
    if (e.target === $('targetModalBackdrop')) closeModal();
  });

  $('targetForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const hosts = $('tfHosts').value.split(/[,，\s]+/).map((s) => s.trim()).filter(Boolean);
    const ports = $('tfPorts').value.split(/[,，\s]+/).map((s) => Number(s.trim())).filter((n) => n > 0 && n <= 65535);
    const processes = $('tfProcs').value.split(/[,，]+/).map((s) => s.trim()).filter(Boolean);
    const payload = {
      id: $('tfId').value.trim(),
      name: $('tfName').value.trim(),
      description: $('tfDesc').value.trim(),
      hosts,
      ports,
      processes,
      pinned: $('tfId').value.trim() === 'ferry-server',
    };
    const res = await fetch('/api/targets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      closeModal();
      fetchEgress();
    }
  });

  $('btnDeleteTarget').addEventListener('click', async () => {
    const id = $('tfId').value.trim();
    if (!id) return;
    const res = await fetch('/api/targets/' + encodeURIComponent(id), { method: 'DELETE' });
    if (res.ok) {
      closeModal();
      fetchEgress();
    }
  });
}

async function bootstrapData() {
  try {
    const [statusRes, histRes] = await Promise.all([
      fetch('/api/status'),
      fetch('/api/metrics/history'),
    ]);
    if (statusRes.ok) {
      const data = await statusRes.json();
      if (data.capture) updateStatus(data.capture);
      if (data.system) updateSystem(data.system, false);
    }
    if (histRes.ok) {
      state.history = (await histRes.json()) || [];
    }
    await Promise.all([fetchEgress(), fetchFlow(), fetchAnomalies(), fetchPackets()]);
  } catch (err) {
    console.error('Bootstrap failed:', err);
  }
}

function connectSSE() {
  if (eventSource) eventSource.close();
  eventSource = new EventSource('/api/stream');

  eventSource.addEventListener('open', () => updateConnBadge('live'));
  eventSource.addEventListener('status', (e) => updateStatus(JSON.parse(e.data)));
  eventSource.addEventListener('metrics', (e) => updateSystem(JSON.parse(e.data), true));
  eventSource.addEventListener('packets', (e) => {
    const batch = JSON.parse(e.data);
    if (!Array.isArray(batch) || !batch.length) return;
    let added = false;
    for (const pkt of batch) {
      if (matchesClientFilter(pkt)) {
        state.packets.unshift(pkt);
        added = true;
      }
    }
    if (state.packets.length > 350) state.packets.length = 350;
    if (state.status) {
      state.status.totalCaptured = (state.status.totalCaptured || 0) + batch.length;
      $('pktCountBadge').textContent = compactNum(state.status.totalCaptured);
      $('pktTotalCount').textContent = state.status.totalCaptured.toLocaleString();
    }
    if (added && state.tab === 'packets') renderPacketTable();
  });
  eventSource.onerror = () => updateConnBadge('offline');
}

function updateConnBadge(mode) {
  const pill = $('connPill');
  pill.classList.remove('paused', 'offline');
  if (mode === 'offline') {
    pill.classList.add('offline');
    pill.innerHTML = '<i class="dot"></i>OFFLINE';
  } else if (state.status?.paused) {
    pill.classList.add('paused');
    pill.innerHTML = '<i class="dot"></i>PAUSED';
  } else {
    pill.innerHTML = '<i class="dot"></i>LIVE';
  }
}

function updateStatus(st) {
  state.status = st;
  $('pktCountBadge').textContent = compactNum(st.totalCaptured || 0);
  $('pktTotalCount').textContent = (st.totalCaptured || 0).toLocaleString();

  const badge = $('captureModeBadge');
  badge.textContent = st.modeLabel || st.mode;
  badge.classList.remove('live-admin', 'limited');
  if (st.mode === 'raw_socket' || st.mode === 'tshark') badge.classList.add('live-admin');
  else if (st.mode === 'connections_only') badge.classList.add('limited');

  $('btnPause').textContent = st.paused ? '恢复' : '暂停';
  updateConnBadge('live');

  const sel = $('ifaceSelect');
  if (st.interfaces?.length && sel.options.length !== st.interfaces.length) {
    sel.innerHTML = st.interfaces
      .map((i) => `<option value="${escapeHtml(i.name)}">${escapeHtml(i.name)} · ${escapeHtml((i.ipv4 || []).join(', '))}</option>`)
      .join('');
    if (st.activeInterface && [...sel.options].some((o) => o.value === st.activeInterface)) {
      sel.value = st.activeInterface;
    }
  }
  if (st.settings) {
    $('optHideSelf').checked = !!st.settings.hideSelfTraffic;
    $('optOnlineGeo').checked = !!st.settings.enableOnlineGeo;
  }

  const banner = $('hintBanner');
  if (st.hint && !state.hintDismissed) {
    $('hintText').textContent = st.hint;
    banner.classList.toggle('warn', st.mode === 'connections_only');
    banner.classList.remove('hidden');
  } else {
    banner.classList.add('hidden');
  }
}

function updateSystem(snap, appendHistory) {
  state.system = snap;
  if (appendHistory) {
    state.history.push({
      t: snap.timestamp,
      cpu: snap.cpuUsage,
      gpu: snap.gpuUsage,
      mem: snap.memPercent,
      outBps: snap.netOutBps,
      inBps: snap.netInBps,
    });
    if (state.history.length > 300) state.history.shift();
  }

  $('hostInfo').textContent = `${snap.hostname} · ${snap.os}/${snap.arch}`;
  $('hwCpuVal').textContent = `${snap.cpuUsage.toFixed(0)}%`;
  $('hwCpuBar').style.width = `${Math.min(100, snap.cpuUsage)}%`;
  $('hwGpuVal').textContent = `${snap.gpuUsage.toFixed(0)}%`;
  $('hwGpuBar').style.width = `${Math.min(100, snap.gpuUsage)}%`;
  $('hwMemVal').textContent = `${snap.memPercent.toFixed(0)}%`;
  $('hwMemSub').textContent = `${(snap.memUsedMb / 1024).toFixed(1)}/${(snap.memTotalMb / 1024).toFixed(0)}G`;

  const thermParts = [];
  if (snap.cpuTempC != null) thermParts.push(`${snap.cpuTempC.toFixed(0)}°C`);
  if (snap.fanRpm != null) thermParts.push(`${snap.fanRpm} RPM`);
  $('hwThermalVal').textContent = thermParts.length ? thermParts.join(' · ') : '未暴露';
  $('hwTempItem').classList.toggle('hidden', thermParts.length === 0 && snap.os === 'darwin');

  $('hwNetOut').textContent = `↑ ${formatRate(snap.netOutBps)}`;
  $('hwNetIn').textContent = `↓ ${formatRate(snap.netInBps)}`;
  $('statConns').textContent = `活跃连接 ${snap.activeConns || 0}`;

  const procs = snap.processes || [];
  const topCpu = procs.reduce((best, p) => (!best || p.cpuPercent > best.cpuPercent ? p : best), null);
  $('hwCulpritText').textContent = topCpu
    ? `头号占用: ${topCpu.name} (CPU ${topCpu.cpuPercent.toFixed(1)}% · RAM ${(topCpu.memMb / 1024).toFixed(1)}G)`
    : '头号占用: --';
  $('hwSpecsLine').textContent = `${snap.cpuName || 'CPU'} · ${snap.gpuName || 'GPU'}`;

  if (state.hwDrawerOpen) {
    renderHardwareChart();
    renderHardwareProcs();
  }
}

function renderHardwareChart() {
  drawTimeSeriesChart($('chartResources'), state.history, [
    { key: 'cpu', color: '#3b82f6', fill: true },
    { key: 'gpu', color: '#8b5cf6', fill: false },
    { key: 'mem', color: '#10b981', fill: false },
  ], { fixedMax: 100, yFormatter: (v) => `${Math.round(v)}%` });
}

function renderHardwareProcs() {
  const procs = [...(state.system?.processes || [])];
  procs.sort((a, b) => {
    if (state.procSort === 'gpu') return b.gpuPercent - a.gpuPercent;
    if (state.procSort === 'mem') return b.memMb - a.memMb;
    if (state.procSort === 'netOut') return b.netOutBps - a.netOutBps;
    return b.cpuPercent - a.cpuPercent;
  });

  const tbody = $('hwProcBody');
  tbody.innerHTML = procs.slice(0, 15).map((p) => `
    <tr>
      <td title="${escapeHtml(p.path || p.name)}"><strong>${escapeHtml(p.name)}</strong> <span class="muted-xs">${p.pid}</span></td>
      <td class="num">${p.cpuPercent.toFixed(1)}%</td>
      <td class="num">${p.gpuPercent.toFixed(1)}%</td>
      <td class="num">${p.memMb >= 1024 ? (p.memMb / 1024).toFixed(1) + ' GB' : Math.round(p.memMb) + ' MB'}</td>
      <td class="num accent-out">${p.netOutBps > 0 ? formatRate(p.netOutBps) : '-'}</td>
      <td><button class="btn-clean btn-xs" data-hw-track="${escapeHtml(p.name)}" data-hw-pid="${p.pid}">抓包</button></td>
    </tr>
  `).join('');

  tbody.querySelectorAll('[data-hw-track]').forEach((btn) => {
    btn.addEventListener('click', () => {
      jumpToPacketsWithFilter({ process: btn.dataset.hwTrack, pid: Number(btn.dataset.hwPid) || 0, search: '' });
    });
  });
}

async function fetchEgress() {
  try {
    const res = await fetch(`/api/egress?window=${state.egressWindow}`);
    if (!res.ok) return;
    state.egress = await res.json();
    renderEgressView(state.egress);
  } catch (err) {
    console.error('Egress fetch failed:', err);
  }
}

function renderEgressView(eg) {
  if (!eg) return;
  $('statOutBytes').textContent = formatBytes(eg.totalOutBytes);
  $('statOutPkts').textContent = `${(eg.totalOutPackets || 0).toLocaleString()} 包`;
  $('statInBytes').textContent = formatBytes(eg.totalInBytes);
  $('statInPkts').textContent = `${(eg.totalInPackets || 0).toLocaleString()} 包`;
  $('statOutShare').textContent = `${(eg.outSharePct || 0).toFixed(1)}%`;

  // Watched Targets (Ferry Server + custom)
  const grid = $('targetsGrid');
  grid.innerHTML = (eg.targets || []).map((ts, idx) => {
    const t = ts.target;
    const ruleDesc = [
      t.hosts?.length ? `目标: ${t.hosts.join(', ')}` : '',
      t.ports?.length ? `端口: ${t.ports.join(', ')}` : '',
      t.processes?.length ? `进程: ${t.processes.join(', ')}` : '',
    ].filter(Boolean).join(' · ');

    const mixCol = (items, emptyText) => {
      if (!items || !items.length) return `<div class="muted-xs">${emptyText}</div>`;
      return items.slice(0, 4).map((it) => `
        <div class="mix-item">
          <span title="${escapeHtml(it.label)}">${escapeHtml(it.label)}</span>
          <span>${it.sharePct.toFixed(0)}%</span>
        </div>
      `).join('');
    };

    const riskBadge = ts.riskLevel === 'high'
      ? '<span class="tag high">显眼特征</span>'
      : ts.riskLevel === 'medium'
      ? '<span class="tag medium">建议关注</span>'
      : '<span class="tag low">常规</span>';

    const filterSeed = (ts.matchedHosts && ts.matchedHosts[0]) || (t.hosts && t.hosts[0]) || '';

    return `
      <div class="target-card ${t.pinned ? 'pinned' : ''}">
        <div class="target-head">
          <div>
            <div class="target-title">${escapeHtml(t.name)} ${riskBadge}</div>
            <div class="target-rules">${escapeHtml(ruleDesc || '未设置规则')}</div>
          </div>
          <button class="btn-clean btn-xs" data-edit-target="${idx}">编辑地址</button>
        </div>

        <div class="target-kpis">
          <div>
            <div class="tk-label">发往该目标 (外发)</div>
            <div class="tk-val accent-out">${formatBytes(ts.outBytes)}</div>
          </div>
          <div>
            <div class="tk-label">接收返回 (下行)</div>
            <div class="tk-val accent-in">${formatBytes(ts.inBytes)}</div>
          </div>
          <div>
            <div class="tk-label">外发占比</div>
            <div class="tk-val">${ts.outSharePct.toFixed(0)}%</div>
          </div>
          <div>
            <div class="tk-label">实时速率 / 均包</div>
            <div class="tk-val">${ts.outBps > 0 ? formatRate(ts.outBps) : (ts.avgPacketSize ? ts.avgPacketSize + ' B' : '-')}</div>
          </div>
        </div>

        <div class="target-mix">
          <div><div class="mix-title">协议构成</div>${mixCol(ts.protocols, '暂无流量')}</div>
          <div><div class="mix-title">出口端口</div>${mixCol(ts.ports, '-')}</div>
          <div><div class="mix-title">来源进程</div>${mixCol(ts.processes, '-')}</div>
        </div>

        ${ts.riskNotes?.length ? `<div class="target-risk-note ${ts.riskLevel}">${escapeHtml(ts.riskNotes.join(' · '))}</div>` : ''}

        <div class="target-foot">
          <span class="muted-xs">${ts.matchedHosts?.length ? '命中: ' + escapeHtml(ts.matchedHosts.slice(0, 2).join(', ')) : '点击右上角「编辑地址」填入真实 IP/域名'}</span>
          <button class="btn-clean btn-xs" data-inspect-target="${escapeHtml(filterSeed)}" ${!filterSeed ? 'disabled' : ''}>查看抓包 →</button>
        </div>
      </div>
    `;
  }).join('');

  grid.querySelectorAll('[data-edit-target]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = eg.targets[Number(btn.dataset.editTarget)].target;
      window.__openTargetModal(target);
    });
  });
  grid.querySelectorAll('[data-inspect-target]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const term = btn.dataset.inspectTarget;
      if (term) jumpToPacketsWithFilter({ search: term, process: '', pid: 0 });
    });
  });

  // 3-column Breakdown Lists
  renderBreakdown($('bdInterface'), eg.byInterface, 'out', (it) => {
    jumpToPacketsWithFilter({ search: it.subLabel || it.label, process: '', pid: 0 });
  });
  renderBreakdown($('bdPort'), eg.byPort, '', (it) => {
    jumpToPacketsWithFilter({ search: it.key, process: '', pid: 0 });
  });
  renderBreakdown($('bdProtocol'), eg.byProtocol, 'in', (it) => {
    jumpToPacketsWithFilter({ protocol: it.key, search: '', process: '', pid: 0 });
  });

  // Top Outbound Processes
  const pBody = $('topProcBody');
  pBody.innerHTML = (eg.byProcess || []).map((p) => `
    <tr data-p-click="${escapeHtml(p.label)}">
      <td><strong>${escapeHtml(p.label)}</strong> <span class="muted-xs">${escapeHtml(p.subLabel || '')}</span></td>
      <td class="num">${p.packets.toLocaleString()}</td>
      <td class="num accent-out">${formatBytes(p.bytes)}</td>
      <td class="num">${p.sharePct.toFixed(1)}%</td>
    </tr>
  `).join('') || `<tr><td colspan="4" class="muted-xs" style="text-align:center;padding:18px">暂无数据</td></tr>`;
  pBody.querySelectorAll('[data-p-click]').forEach((tr) => {
    tr.addEventListener('click', () => jumpToPacketsWithFilter({ process: tr.dataset.pClick, pid: 0, search: '' }));
  });

  // Top Outbound Destinations
  const dBody = $('topDestBody');
  dBody.innerHTML = (eg.byDestination || []).map((d) => `
    <tr data-d-click="${escapeHtml(d.label)}">
      <td class="dest-cell" title="${escapeHtml(d.label)}"><strong>${escapeHtml(d.label)}</strong></td>
      <td style="font-family:var(--mono);color:var(--text-dim)">${escapeHtml(d.subLabel || '-')}</td>
      <td class="num accent-out">${formatBytes(d.bytes)}</td>
      <td class="num">${d.sharePct.toFixed(1)}%</td>
    </tr>
  `).join('') || `<tr><td colspan="4" class="muted-xs" style="text-align:center;padding:18px">暂无数据</td></tr>`;
  dBody.querySelectorAll('[data-d-click]').forEach((tr) => {
    tr.addEventListener('click', () => jumpToPacketsWithFilter({ search: tr.dataset.dClick, process: '', pid: 0 }));
  });
}

function renderBreakdown(container, items, barClass, onClick) {
  if (!items || !items.length) {
    container.innerHTML = `<div class="muted-xs" style="padding:12px 0">等待捕获出口数据包...</div>`;
    return;
  }
  container.innerHTML = items.slice(0, 7).map((it, idx) => `
    <div class="bd-row" data-bd-idx="${idx}">
      <div class="bd-top">
        <div class="bd-name" title="${escapeHtml(it.label)}">
          ${escapeHtml(it.label)}
          ${it.subLabel ? `<span class="bd-sub">${escapeHtml(it.subLabel)}</span>` : ''}
        </div>
        <div class="bd-val">${formatBytes(it.bytes)} · ${it.sharePct.toFixed(1)}%</div>
      </div>
      <div class="bd-track"><div class="bd-fill ${barClass}" style="width:${Math.max(2, it.sharePct)}%"></div></div>
    </div>
  `).join('');

  container.querySelectorAll('[data-bd-idx]').forEach((row) => {
    row.addEventListener('click', () => onClick(items[Number(row.dataset.bdIdx)]));
  });
}

async function fetchFlow() {
  try {
    const res = await fetch(`/api/flow?direction=${encodeURIComponent(state.flowDirection)}&window=${state.egressWindow}`);
    if (!res.ok) return;
    state.flow = await res.json();
    if (state.tab === 'egress' && sankeyMain) {
      sankeyMain.setData(state.flow);
    }
  } catch (err) {
    console.error('Flow fetch failed:', err);
  }
}

async function fetchAnomalies() {
  try {
    const res = await fetch(`/api/anomalies?window=${state.auditWindow}`);
    if (!res.ok) return;
    state.anomalies = await res.json();
    renderAnomalies(state.anomalies);
  } catch (err) {
    console.error('Anomalies fetch failed:', err);
  }
}

function renderAnomalies(rep) {
  if (!rep) return;
  const sigCount = (rep.signals || []).length;
  const badge = $('auditCountBadge');
  badge.textContent = String(sigCount);
  badge.classList.toggle('hidden', sigCount === 0);
  badge.classList.toggle('warn', rep.highCount > 0);

  // Sync top summary KPI on Egress tab
  const scoreEl = $('statRiskScore');
  scoreEl.textContent = `${rep.visibilityRiskScore} / 100`;
  scoreEl.className = 'stat-num ' + (rep.riskLevel === 'high' ? 'accent-danger' : rep.riskLevel === 'medium' ? 'accent-out' : 'accent-in');
  $('statRiskLabel').textContent = rep.riskLevel === 'high'
    ? `高显眼特征 (${rep.highCount} 高 / ${rep.mediumCount} 中)`
    : rep.riskLevel === 'medium'
    ? `中度特征 (${sigCount} 项待核查)`
    : '常规办公特征 · 正常';

  // Audit tab hero
  $('auditScoreNum').textContent = String(rep.visibilityRiskScore);
  const ring = $('auditHero').querySelector('.audit-score-ring');
  ring.className = `audit-score-ring ${rep.riskLevel}`;
  $('auditVerdictTitle').textContent = rep.riskLevel === 'high'
    ? '检测到高显眼度异常流量特征（易触发边界/NDR 关注）'
    : rep.riskLevel === 'medium'
    ? '存在中度特征信号（建议核查对应进程与端口）'
    : '整体出口流量特征平稳常规';
  $('auditVerdictDesc').textContent = rep.summary;
  $('auditMetaRow').innerHTML = `
    <span>已审计通信流: ${rep.checkedFlows} 条</span>
    <span>已检查 DNS: ${rep.checkedDns} 次</span>
    <span>高显眼: ${rep.highCount}</span>
    <span>中度关注: ${rep.mediumCount}</span>
    <span>低提示: ${rep.lowCount}</span>
  `;

  const tbody = $('auditSignalsBody');
  if (!sigCount) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:28px;color:var(--text-muted)">当前时间窗口内未检测到显著异常流量特征</td></tr>`;
    return;
  }

  tbody.innerHTML = rep.signals.map((s) => {
    const sevText = s.severity === 'high' ? '高显眼' : s.severity === 'medium' ? '中关注' : '提示';
    return `
      <tr>
        <td><span class="tag ${s.severity}">${sevText}</span></td>
        <td><strong>${escapeHtml(s.ruleLabel)}</strong></td>
        <td>${escapeHtml(s.processName)} <span class="muted-xs">${s.pid || ''}</span></td>
        <td style="font-family:var(--mono)">${escapeHtml(s.target)}</td>
        <td class="wrap-cell" style="font-family:var(--mono);font-size:11.5px">${escapeHtml(s.evidence)}</td>
        <td class="wrap-cell" style="color:var(--text-muted)">${escapeHtml(s.explanation)}</td>
        <td><button class="btn-clean btn-xs" data-audit-filter="${escapeHtml(s.filterTerm)}">核查抓包 →</button></td>
      </tr>
    `;
  }).join('');

  tbody.querySelectorAll('[data-audit-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      jumpToPacketsWithFilter({ search: btn.dataset.auditFilter, process: '', pid: 0 });
    });
  });
}

async function fetchPackets() {
  const qs = new URLSearchParams();
  if (state.filters.direction) qs.set('direction', state.filters.direction);
  if (state.filters.protocol) qs.set('protocol', state.filters.protocol);
  if (state.filters.search) qs.set('search', state.filters.search);
  if (state.filters.process) qs.set('process', state.filters.process);
  if (state.filters.pid) qs.set('pid', String(state.filters.pid));
  if (state.filters.minSize) qs.set('minSize', String(state.filters.minSize));
  qs.set('limit', '250');

  try {
    const res = await fetch('/api/packets?' + qs.toString());
    if (!res.ok) return;
    state.packets = (await res.json()) || [];
    renderPacketTable();
  } catch (err) {
    console.error('Packets fetch failed:', err);
  }
}

function matchesClientFilter(p) {
  const f = state.filters;
  if (f.direction && f.direction !== 'all' && p.direction !== f.direction) return false;
  if (f.protocol && p.protocol.toUpperCase() !== f.protocol.toUpperCase() && p.transport.toUpperCase() !== f.protocol.toUpperCase()) return false;
  if (f.pid > 0 && p.pid !== f.pid) return false;
  if (f.process && !(p.processName || '').toLowerCase().includes(f.process.toLowerCase())) return false;
  if (f.minSize > 0 && p.size < f.minSize) return false;
  if (f.search) {
    const hay = `${p.processName} ${p.pid} ${p.interfaceName || ''} ${p.domain || ''} ${p.srcIp} ${p.dstIp} ${p.srcPort} ${p.dstPort} ${p.protocol} ${p.geo?.country || ''} ${p.geo?.org || ''} ${p.summary || ''} ${p.payloadPreview || ''}`.toLowerCase();
    if (!hay.includes(f.search.toLowerCase())) return false;
  }
  return true;
}

function renderPacketTable() {
  const tbody = $('pktTableBody');
  $('pktShownCount').textContent = String(state.packets.length);
  if (!state.packets.length) {
    tbody.innerHTML = `<tr><td colspan="9" style="text-align:center;padding:28px;color:var(--text-dim)">当前条件下暂无数据包</td></tr>`;
    return;
  }

  tbody.innerHTML = state.packets.map((p) => {
    const selected = p.id === state.selectedPacketId ? 'selected' : '';
    const destPrimary = p.domain || p.remoteIp;
    const destSub = p.domain ? `${p.remoteIp}:${p.remotePort}` : `:${p.remotePort}`;
    return `
      <tr class="${selected}" data-pkt-id="${p.id}">
        <td class="num muted-xs">${p.id}</td>
        <td style="font-family:var(--mono);color:var(--text-muted)">${formatTime(p.timestamp)}</td>
        <td><span class="tag ${p.direction}">${p.direction === 'out' ? 'OUT ↑' : 'IN ↓'}</span></td>
        <td style="font-family:var(--mono);font-size:11px;color:var(--text-muted)">${escapeHtml(p.interfaceName || '-')}</td>
        <td><strong>${escapeHtml(p.processName)}</strong> <span class="muted-xs">${p.pid || ''}</span></td>
        <td><span class="tag accent">${escapeHtml(p.protocol)}</span></td>
        <td class="dest-cell" title="${escapeHtml(destPrimary)} (${escapeHtml(destSub)})">
          <strong>${escapeHtml(destPrimary)}</strong> <span class="muted-xs">${escapeHtml(destSub)}</span>
        </td>
        <td class="num">${formatBytes(p.size)}</td>
        <td class="summary-cell" title="${escapeHtml(p.summary)}">${escapeHtml(p.summary)}</td>
      </tr>
    `;
  }).join('');

  tbody.querySelectorAll('tr[data-pkt-id]').forEach((tr) => {
    tr.addEventListener('click', () => selectPacket(Number(tr.dataset.pktId)));
  });
  if ($('optAutoScroll')?.checked) $('pktScrollBox').scrollTop = 0;
}

async function selectPacket(id) {
  state.selectedPacketId = id;
  renderPacketTable();
  $('inspTitle').textContent = `数据包 #${id}`;
  $('inspectorBody').innerHTML = `<div class="empty-state"><div class="muted-xs">加载包体中...</div></div>`;
  try {
    const res = await fetch(`/api/packets/${id}`);
    if (!res.ok) {
      $('inspectorBody').innerHTML = `<div class="empty-state"><div>该数据包已从缓冲区淘汰</div></div>`;
      return;
    }
    const detail = await res.json();
    renderPacketInspector($('inspectorBody'), detail, {
      onFilterProcess: (proc, pid) => jumpToPacketsWithFilter({ process: proc, pid: pid || 0 }),
      onFilterDomain: (dom) => jumpToPacketsWithFilter({ search: dom }),
    });
  } catch (err) {
    $('inspectorBody').innerHTML = `<div class="empty-state"><div>加载失败: ${escapeHtml(err.message)}</div></div>`;
  }
}

function jumpToPacketsWithFilter(patch) {
  state.filters = { ...state.filters, ...patch };
  syncPacketFilterUI();
  switchTab('packets');
  fetchPackets();
}

function syncPacketFilterUI() {
  $('pktDirChips').querySelectorAll('.seg').forEach((c) => c.classList.toggle('active', c.dataset.dir === state.filters.direction));
  $('pktProtoChips').querySelectorAll('.seg').forEach((c) => c.classList.toggle('active', c.dataset.proto === state.filters.protocol));
  $('pktMinSize').value = String(state.filters.minSize || 0);
  $('pktSearch').value = state.filters.search || '';

  const tags = [];
  if (state.filters.process) {
    tags.push({ label: `进程: ${state.filters.process}${state.filters.pid ? ' (PID ' + state.filters.pid + ')' : ''}`, clear: () => { state.filters.process = ''; state.filters.pid = 0; } });
  }
  if (state.filters.search) {
    tags.push({ label: `关键字: ${state.filters.search}`, clear: () => { state.filters.search = ''; } });
  }
  const wrap = $('activeFilterTags');
  if (!tags.length) {
    wrap.classList.add('hidden');
    wrap.innerHTML = '';
  } else {
    wrap.classList.remove('hidden');
    wrap.innerHTML = tags.map((t, idx) => `<span class="filter-tag">${escapeHtml(t.label)} <button data-rm-tag="${idx}">✕</button></span>`).join('');
    wrap.querySelectorAll('[data-rm-tag]').forEach((btn) => {
      btn.addEventListener('click', () => {
        tags[Number(btn.dataset.rmTag)].clear();
        syncPacketFilterUI();
        fetchPackets();
      });
    });
  }
}

function compactNum(n) {
  if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
  if (n >= 1e3) return (n / 1e3).toFixed(1) + 'K';
  return String(n);
}

document.addEventListener('DOMContentLoaded', init);
