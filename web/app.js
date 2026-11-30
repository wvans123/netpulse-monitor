import {
  drawTimeSeriesChart,
  escapeHtml,
  formatBytes,
  formatRate,
  formatTime,
} from './charts.js';
import { renderPacketInspector } from './inspector.js';

const state = {
  tab: 'overview',
  hwDrawerOpen: false,
  status: null,
  system: null,
  history: [],
  egress: null,
  anomalies: null,
  egressWindow: 300,
  auditWindow: 300,
  activeTargetId: 'ferry-server',
  bdTab: 'dest',
  packets: [],
  selectedPacketId: null,
  procSort: 'cpu',
  hintDismissed: false,
  shutdownDone: false,
  filters: {
    direction: 'out',
    protocol: '',
    search: '',
    process: '',
    pid: 0,
  },
};

const $ = (id) => document.getElementById(id);
let eventSource = null;

function init() {
  initTheme();
  bindNavigation();
  bindControls();
  bindModals();
  bootstrapData();
  connectSSE();

  setInterval(() => {
    if (state.shutdownDone) return;
    if (state.tab === 'overview') {
      fetchEgress();
      fetchAnomalies();
    } else if (state.tab === 'audit') {
      fetchAnomalies();
    }
  }, 2500);

  window.addEventListener('resize', () => {
    if (state.hwDrawerOpen) renderHardwareChart();
  });
}

function initTheme() {
  if (localStorage.getItem('netpulse-theme') === 'light') {
    document.body.classList.add('theme-light');
  }
  $('btnTheme').addEventListener('click', () => {
    const isLight = document.body.classList.toggle('theme-light');
    localStorage.setItem('netpulse-theme', isLight ? 'light' : 'dark');
    if (state.hwDrawerOpen) renderHardwareChart();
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
  if (tab === 'overview') { fetchEgress(); fetchAnomalies(); }
  else if (tab === 'audit') fetchAnomalies();
  else if (tab === 'packets') fetchPackets();
}

function bindControls() {
  $('btnToggleHw').addEventListener('click', () => {
    state.hwDrawerOpen = !state.hwDrawerOpen;
    $('hwDrawer').classList.toggle('hidden', !state.hwDrawerOpen);
    $('btnToggleHw').textContent = state.hwDrawerOpen ? '收起进程 ▴' : '展开进程 ▾';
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
      fetchAnomalies();
    }
  });

  // Settings popover
  $('btnSettings').addEventListener('click', (e) => {
    e.stopPropagation();
    $('settingsModal').classList.toggle('hidden');
  });
  $('btnCloseSettings').addEventListener('click', () => $('settingsModal').classList.add('hidden'));
  document.addEventListener('click', (e) => {
    if (!$('settingsModal').contains(e.target) && e.target !== $('btnSettings')) {
      $('settingsModal').classList.add('hidden');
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

  const buildFilterQS = () => {
    const p = new URLSearchParams();
    if (state.filters.direction) p.set('direction', state.filters.direction);
    if (state.filters.protocol) p.set('protocol', state.filters.protocol);
    if (state.filters.search) p.set('search', state.filters.search);
    if (state.filters.process) p.set('process', state.filters.process);
    if (state.filters.pid) p.set('pid', String(state.filters.pid));
    return p.toString();
  };
  $('btnExportPcap').addEventListener('click', () => { window.location.href = '/api/export/pcap?' + buildFilterQS(); });
  $('btnExportJson').addEventListener('click', () => { window.location.href = '/api/export/json?' + buildFilterQS(); });

  $('btnDismissHint').addEventListener('click', () => {
    state.hintDismissed = true;
    $('hintBanner').classList.add('hidden');
  });

  // Window & Breakdown switchers
  $('egressWinChips').querySelectorAll('.seg').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.egressWindow = Number(btn.dataset.win) || 300;
      $('egressWinChips').querySelectorAll('.seg').forEach((b) => b.classList.toggle('active', b === btn));
      fetchEgress();
    });
  });

  $('breakdownTabs').querySelectorAll('.seg').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.bdTab = btn.dataset.bd;
      $('breakdownTabs').querySelectorAll('.seg').forEach((b) => b.classList.toggle('active', b === btn));
      renderBreakdownTable();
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
  $('pktProtoSelect').addEventListener('change', (e) => {
    state.filters.protocol = e.target.value;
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
    state.filters = { direction: 'out', protocol: '', search: '', process: '', pid: 0 };
    syncPacketFilterUI();
    fetchPackets();
  });
  $('btnCloseInspector').addEventListener('click', () => {
    state.selectedPacketId = null;
    renderPacketInspector($('inspectorBody'), null);
    renderPacketTable();
  });
}

function bindModals() {
  // Quit modal
  const closeQuit = () => $('quitModalBackdrop').classList.add('hidden');
  $('btnQuit').addEventListener('click', () => $('quitModalBackdrop').classList.remove('hidden'));
  $('btnCancelQuit').addEventListener('click', closeQuit);
  $('btnCancelQuitX').addEventListener('click', closeQuit);
  $('quitModalBackdrop').addEventListener('click', (e) => { if (e.target === $('quitModalBackdrop')) closeQuit(); });
  $('btnConfirmQuit').addEventListener('click', async () => {
    state.shutdownDone = true;
    closeQuit();
    if (eventSource) eventSource.close();
    try { await fetch('/api/shutdown', { method: 'POST' }); } catch {}
    $('shutdownOverlay').classList.remove('hidden');
  });

  // Target editor modal
  const openTargetModal = (target = null) => {
    $('targetModalTitle').textContent = target ? `配置 ${target.name}` : '新建追踪目标';
    $('tfId').value = target?.id || '';
    $('tfName').value = target?.name || '';
    $('tfHosts').value = (target?.hosts || []).join(', ');
    $('tfPorts').value = (target?.ports || []).join(', ');
    $('tfProcs').value = (target?.processes || []).join(', ');
    $('btnDeleteTarget').classList.toggle('hidden', !target || target.id === 'ferry-server');
    $('targetModalBackdrop').classList.remove('hidden');
  };
  const closeTargetModal = () => $('targetModalBackdrop').classList.add('hidden');

  $('btnAddTarget').addEventListener('click', () => openTargetModal(null));
  $('btnEditActiveTarget').addEventListener('click', () => {
    const cur = getActiveTargetStat()?.target || null;
    openTargetModal(cur);
  });
  $('btnInspectTarget').addEventListener('click', () => {
    const st = getActiveTargetStat();
    const term = st?.matchedHosts?.[0] || st?.target?.hosts?.[0] || '';
    if (term) jumpToPacketsWithFilter({ search: term, process: '', pid: 0, direction: 'all' });
  });
  $('btnCloseTargetModal').addEventListener('click', closeTargetModal);
  $('btnCancelTarget').addEventListener('click', closeTargetModal);
  $('targetModalBackdrop').addEventListener('click', (e) => { if (e.target === $('targetModalBackdrop')) closeTargetModal(); });

  $('targetForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const hosts = $('tfHosts').value.split(/[,，\s]+/).map((s) => s.trim()).filter(Boolean);
    const ports = $('tfPorts').value.split(/[,，\s]+/).map((s) => Number(s.trim())).filter((n) => n > 0 && n <= 65535);
    const processes = $('tfProcs').value.split(/[,，]+/).map((s) => s.trim()).filter(Boolean);
    const payload = {
      id: $('tfId').value.trim(),
      name: $('tfName').value.trim(),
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
      closeTargetModal();
      fetchEgress();
    }
  });

  $('btnDeleteTarget').addEventListener('click', async () => {
    const id = $('tfId').value.trim();
    if (!id) return;
    const res = await fetch('/api/targets/' + encodeURIComponent(id), { method: 'DELETE' });
    if (res.ok) {
      state.activeTargetId = 'ferry-server';
      closeTargetModal();
      fetchEgress();
    }
  });
}

async function quickMarkAsFerry(host) {
  if (!host) return;
  const res = await fetch('/api/targets/quick-ferry', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ host }),
  });
  if (res.ok) {
    state.activeTargetId = 'ferry-server';
    await fetchEgress();
  }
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
    if (histRes.ok) state.history = (await histRes.json()) || [];
    await Promise.all([fetchEgress(), fetchAnomalies(), fetchPackets()]);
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
  eventSource.onerror = () => { if (!state.shutdownDone) updateConnBadge('offline'); };
}

function updateConnBadge(mode) {
  const pill = $('connPill');
  pill.classList.remove('paused', 'offline');
  if (mode === 'offline') { pill.classList.add('offline'); pill.textContent = 'OFFLINE'; }
  else if (state.status?.paused) { pill.classList.add('paused'); pill.textContent = 'PAUSED'; }
  else { pill.textContent = 'LIVE'; }
}

function updateStatus(st) {
  state.status = st;
  $('pktCountBadge').textContent = compactNum(st.totalCaptured || 0);
  $('pktTotalCount').textContent = (st.totalCaptured || 0).toLocaleString();

  const badge = $('captureModeBadge');
  badge.textContent = st.modeLabel || st.mode;
  badge.classList.remove('good', 'warn');
  if (st.mode === 'raw_socket' || st.mode === 'tshark' || st.mode === 'tcp_estats') badge.classList.add('good');
  else if (st.mode === 'connections_only') badge.classList.add('warn');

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
    state.history.push({ t: snap.timestamp, cpu: snap.cpuUsage, gpu: snap.gpuUsage, mem: snap.memPercent });
    if (state.history.length > 300) state.history.shift();
  }

  $('hwCpuVal').textContent = `${snap.cpuUsage.toFixed(0)}%`;
  $('hwGpuVal').textContent = `${snap.gpuUsage.toFixed(0)}%`;
  $('hwMemVal').textContent = `${snap.memPercent.toFixed(0)}%`;
  $('hwMemSub').textContent = `(${(snap.memUsedMb / 1024).toFixed(1)}/${(snap.memTotalMb / 1024).toFixed(0)}G)`;

  const thermParts = [];
  if (snap.cpuTempC != null) thermParts.push(`${snap.cpuTempC.toFixed(0)}°C`);
  if (snap.fanRpm != null) thermParts.push(`${snap.fanRpm} RPM`);
  $('hwTempWrap').classList.toggle('hidden', thermParts.length === 0);
  if (thermParts.length) $('hwThermalVal').textContent = thermParts.join(' · ');

  $('statLiveRate').textContent = `↑ ${formatRate(snap.netOutBps)}`;
  $('statLiveIn').textContent = `↓ ${formatRate(snap.netInBps)} · ${snap.activeConns || 0} 连接`;

  const procs = snap.processes || [];
  const topCpu = procs.reduce((best, p) => (!best || p.cpuPercent > best.cpuPercent ? p : best), null);
  $('hwCulpritText').textContent = topCpu ? `头号进程: ${topCpu.name} (${topCpu.cpuPercent.toFixed(0)}%)` : '头号进程: --';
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
  tbody.innerHTML = procs.slice(0, 12).map((p) => `
    <tr>
      <td title="${escapeHtml(p.path || p.name)}"><strong>${escapeHtml(p.name)}</strong> <span class="muted">${p.pid}</span></td>
      <td class="num">${p.cpuPercent.toFixed(1)}%</td>
      <td class="num">${p.gpuPercent.toFixed(1)}%</td>
      <td class="num">${p.memMb >= 1024 ? (p.memMb / 1024).toFixed(1) + 'G' : Math.round(p.memMb) + 'M'}</td>
      <td class="num accent-out">${p.netOutBps > 0 ? formatRate(p.netOutBps) : '-'}</td>
      <td><button class="btn btn-xs" data-hw-track="${escapeHtml(p.name)}" data-hw-pid="${p.pid}">查包</button></td>
    </tr>
  `).join('');
  tbody.querySelectorAll('[data-hw-track]').forEach((btn) => {
    btn.addEventListener('click', () => jumpToPacketsWithFilter({ process: btn.dataset.hwTrack, pid: Number(btn.dataset.hwPid) || 0, search: '', direction: 'all' }));
  });
}

async function fetchEgress() {
  try {
    const res = await fetch(`/api/egress?window=${state.egressWindow}`);
    if (!res.ok) return;
    state.egress = await res.json();
    renderOverview(state.egress);
  } catch (err) {
    console.error('Egress fetch failed:', err);
  }
}

function getActiveTargetStat() {
  const list = state.egress?.targets || [];
  return list.find((t) => t.target.id === state.activeTargetId) || list[0] || null;
}

function renderOverview(eg) {
  if (!eg) return;
  const realBytes = eg.realByteMode !== false;

  $('statOutBytes').textContent = realBytes ? formatBytes(eg.totalOutBytes) : `${(eg.totalOutPackets || 0)} 条连接`;
  $('statOutSub').textContent = realBytes ? `${(eg.totalOutPackets || 0).toLocaleString()} 包 · 占比 ${(eg.outSharePct || 0).toFixed(0)}%` : '免管理员模式（无字节数）';
  $('statInBytes').textContent = realBytes ? formatBytes(eg.totalInBytes) : '-';
  $('statInSub').textContent = realBytes ? `${(eg.totalInPackets || 0).toLocaleString()} 包` : '提权后显示精确字节';

  // Proxy badge in top status strip
  const pInfo = eg.proxyChain?.proxy;
  const pBadge = $('proxySummaryBadge');
  const pDetails = [];
  if (pInfo?.systemProxyEnabled && pInfo.systemProxyServer) pDetails.push(`系统代理 ${pInfo.systemProxyServer}`);
  if (pInfo?.detectedProxies?.length) {
    const topP = pInfo.detectedProxies[0];
    const ports = topP.listenPorts?.length ? ':' + topP.listenPorts.join('/') : '';
    pDetails.push(`本机代理 ${topP.processName}${ports}`);
  }
  if (pInfo?.pacUrl) pDetails.push(`PAC`);
  if (pInfo?.envProxy) pDetails.push(pInfo.envProxy);

  if (pDetails.length) {
    pBadge.textContent = '已识别代理: ' + pDetails.slice(0, 2).join(' · ');
    pBadge.classList.add('active');
    $('proxyDetailLine').textContent = pDetails.join(' · ');
  } else {
    pBadge.textContent = '代理状态: 直连 / 未检测到系统代理';
    pBadge.classList.remove('active');
    $('proxyDetailLine').textContent = '';
  }

  // BLOCK 1: 3-step Proxy & Exit Chain
  const ferryHosts = new Set((eg.targets?.find((t) => t.target.id === 'ferry-server')?.matchedHosts || []));
  const fmtMetric = (it) => realBytes ? formatBytes(it.bytes) : `${it.packets} 连接`;

  const renderChainCol = (el, items, kind) => {
    if (!items || !items.length) {
      el.innerHTML = `<div class="muted" style="padding:12px 4px">等待捕获流量...</div>`;
      return;
    }
    el.innerHTML = items.slice(0, 6).map((it) => {
      const isFerry = kind === 'up' && ferryHosts.has(it.key);
      return `
        <div class="chain-item ${isFerry ? 'ferry-hit' : ''}" data-chain-kind="${kind}" data-chain-key="${escapeHtml(it.key)}" data-chain-label="${escapeHtml(it.label)}">
          <div class="chain-left">
            <div class="chain-name" title="${escapeHtml(it.label)}">${isFerry ? '★ ' : ''}${escapeHtml(it.label)}</div>
            <div class="chain-sub">${escapeHtml(it.subLabel || '')}</div>
          </div>
          <div class="chain-right">
            <span class="chain-val">${fmtMetric(it)}</span>
            ${kind === 'up' && !isFerry ? `<button class="btn btn-xs" data-mark-ferry="${escapeHtml(it.key)}" title="将此地址归入 Ferry Server 统计">设为 Ferry</button>` : ''}
          </div>
        </div>
      `;
    }).join('');

    el.querySelectorAll('[data-mark-ferry]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        quickMarkAsFerry(btn.dataset.markFerry);
      });
    });
    el.querySelectorAll('.chain-item').forEach((row) => {
      row.addEventListener('click', () => {
        const k = row.dataset.chainKind;
        if (k === 'app') jumpToPacketsWithFilter({ process: row.dataset.chainKey, pid: 0, search: '', direction: 'all' });
        else if (k === 'up') jumpToPacketsWithFilter({ search: row.dataset.chainKey, process: '', pid: 0, direction: 'all' });
        else jumpToPacketsWithFilter({ search: '', process: '', pid: 0, direction: 'out' });
      });
    });
  };

  renderChainCol($('chainLocalApps'), eg.proxyChain?.localApps, 'app');
  renderChainCol($('chainProxyHops'), eg.proxyChain?.proxyHops, 'hop');
  renderChainCol($('chainUpstreams'), eg.proxyChain?.upstreams, 'up');

  // BLOCK 2: Ferry Server & Custom Target Focused Card
  const targets = eg.targets || [];
  $('targetSwitcher').innerHTML = targets.map((ts) => `
    <button class="seg ${ts.target.id === state.activeTargetId ? 'active' : ''}" data-tid="${escapeHtml(ts.target.id)}">
      ${ts.target.id === 'ferry-server' ? '★ ' : ''}${escapeHtml(ts.target.name)}
    </button>
  `).join('');
  $('targetSwitcher').querySelectorAll('[data-tid]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.activeTargetId = btn.dataset.tid;
      renderOverview(state.egress);
    });
  });

  const activeTs = getActiveTargetStat();
  const ferryBody = $('ferryBody');
  if (!activeTs) {
    ferryBody.innerHTML = `<div class="muted">暂无追踪目标</div>`;
  } else if (activeTs.outPackets === 0 && activeTs.inPackets === 0) {
    const rulesText = (activeTs.target.hosts || []).join(', ') || '未设置';
    const resolvedText = activeTs.resolvedIps?.length ? ` → 已自动解析 IP: ${activeTs.resolvedIps.join(', ')}` : '';
    ferryBody.innerHTML = `
      <div class="ferry-empty">
        <div>
          <strong>暂未匹配到「${escapeHtml(activeTs.target.name)}」流量</strong>（规则：<code style="font-family:var(--mono)">${escapeHtml(rulesText)}${escapeHtml(resolvedText)}</code>）
          <div class="muted" style="margin-top:4px">请点右上角「编辑地址」粘贴服务器网址/域名/IP（会自动解析其 IP），或在上方的「③ 外部目标」中点「设为 Ferry」；产生访问后此处会自动统计。</div>
        </div>
      </div>
    `;
  } else {
    const rulesBar = [
      (activeTs.target.hosts || []).length ? `规则: ${activeTs.target.hosts.join(', ')}` : '',
      activeTs.resolvedIps?.length ? `已解析 IP: ${activeTs.resolvedIps.slice(0, 4).join(', ')}` : '',
    ].filter(Boolean).join(' · ');
    const renderMini = (items) => {
      if (!items?.length) return `<div class="muted">暂无</div>`;
      return items.slice(0, 4).map((x) => `
        <div class="fd-item">
          <span title="${escapeHtml(x.label)}">${escapeHtml(x.label)}</span>
          <span class="muted">${realBytes ? formatBytes(x.bytes) : x.packets + '条'} (${x.sharePct.toFixed(0)}%)</span>
        </div>
      `).join('');
    };
    ferryBody.innerHTML = `
      ${rulesBar ? `<div class="muted" style="font-family:var(--mono);font-size:11px">${escapeHtml(rulesBar)}</div>` : ''}
      <div class="ferry-kpis">
        <div class="fk-box">
          <div class="fk-k">发往 ${escapeHtml(activeTs.target.name)} (外发)</div>
          <div class="fk-v accent-out">${realBytes ? formatBytes(activeTs.outBytes) : activeTs.outPackets + ' 连接'}</div>
        </div>
        <div class="fk-box">
          <div class="fk-k">返回接收 (下行)</div>
          <div class="fk-v accent-in">${realBytes ? formatBytes(activeTs.inBytes) : '-'}</div>
        </div>
        <div class="fk-box">
          <div class="fk-k">外发占比 / 均包</div>
          <div class="fk-v">${realBytes ? activeTs.outSharePct.toFixed(0) + '% · ' + (activeTs.avgPacketSize || 0) + 'B' : '-'}</div>
        </div>
        <div class="fk-box">
          <div class="fk-k">当前外发速率</div>
          <div class="fk-v">${activeTs.outBps > 0 ? formatRate(activeTs.outBps) : '空闲'}</div>
        </div>
      </div>
      <div class="ferry-details">
        <div class="fd-col"><div class="fd-title">流量类型（协议构成）</div>${renderMini(activeTs.protocols)}</div>
        <div class="fd-col"><div class="fd-title">目标端口</div>${renderMini(activeTs.ports)}</div>
        <div class="fd-col"><div class="fd-title">涉及进程</div>${renderMini(activeTs.processes)}</div>
      </div>
      ${activeTs.riskNotes?.length ? `<div class="ferry-note ${activeTs.riskLevel}">审计提示：${escapeHtml(activeTs.riskNotes.join(' · '))}</div>` : ''}
    `;
  }

  // BLOCK 3: Tabbed Breakdown Table
  renderBreakdownTable();
}

function renderBreakdownTable() {
  const eg = state.egress;
  if (!eg) return;
  const realBytes = eg.realByteMode !== false;
  $('bdVolHeader').textContent = realBytes ? '外发流量' : '连接记录数';

  let list = [];
  if (state.bdTab === 'dest') list = eg.byDestination || [];
  else if (state.bdTab === 'port') list = eg.byPort || [];
  else if (state.bdTab === 'proc') list = eg.byProcess || [];
  else if (state.bdTab === 'iface') list = eg.byInterface || [];
  else list = eg.byProtocol || [];

  const tbody = $('breakdownBody');
  if (!list.length) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:22px;color:var(--text-dim)">等待流量数据...</td></tr>`;
    return;
  }

  tbody.innerHTML = list.map((it) => `
    <tr>
      <td><strong>${escapeHtml(it.label)}</strong></td>
      <td class="muted" style="font-family:var(--mono)">${escapeHtml(it.subLabel || '-')}</td>
      <td class="num accent-out">${realBytes ? formatBytes(it.bytes) : it.packets + ' 条'}</td>
      <td class="num">
        <span class="pct-bar">
          <span>${it.sharePct.toFixed(1)}%</span>
          <span class="pct-track"><i style="width:${Math.max(2, it.sharePct)}%"></i></span>
        </span>
      </td>
      <td class="num">
        ${state.bdTab === 'dest' ? `<button class="btn btn-xs" data-bd-ferry="${escapeHtml(it.key)}">★ 设为 Ferry</button> ` : ''}
        <button class="btn btn-xs" data-bd-go="${escapeHtml(it.key)}" data-bd-type="${state.bdTab}">查包</button>
      </td>
    </tr>
  `).join('');

  tbody.querySelectorAll('[data-bd-ferry]').forEach((btn) => {
    btn.addEventListener('click', () => quickMarkAsFerry(btn.dataset.bdFerry));
  });
  tbody.querySelectorAll('[data-bd-go]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const k = btn.dataset.bdGo;
      const t = btn.dataset.bdType;
      if (t === 'proc') jumpToPacketsWithFilter({ process: k, pid: 0, search: '', direction: 'all' });
      else if (t === 'proto') jumpToPacketsWithFilter({ protocol: k, search: '', process: '', pid: 0, direction: 'out' });
      else jumpToPacketsWithFilter({ search: k, process: '', pid: 0, direction: 'out' });
    });
  });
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

  const scoreEl = $('statRiskScore');
  if (rep.riskLevel === 'high') { scoreEl.textContent = `${rep.visibilityRiskScore} 分 (高)`; scoreEl.className = 'kpi-v accent-danger'; }
  else if (rep.riskLevel === 'medium') { scoreEl.textContent = `${rep.visibilityRiskScore} 分 (中)`; scoreEl.className = 'kpi-v accent-out'; }
  else { scoreEl.textContent = `${rep.visibilityRiskScore} 分 (常规)`; scoreEl.className = 'kpi-v accent-in'; }
  $('statRiskLabel').textContent = sigCount ? `${sigCount} 项特征 · 点击查看 →` : '未见异常特征';

  $('auditScoreNum').textContent = String(rep.visibilityRiskScore);
  $('auditRing').className = `audit-score-ring ${rep.riskLevel}`;
  $('auditVerdictTitle').textContent = rep.riskLevel === 'high'
    ? '存在高显眼度流量特征（易引起 NDR/DLP 关注）'
    : rep.riskLevel === 'medium'
    ? '存在中度特征信号（建议核查对应进程与端口）'
    : '整体流量特征平稳常规';
  $('auditVerdictDesc').textContent = rep.summary;
  $('auditMetaRow').innerHTML = `<span>已审计流: ${rep.checkedFlows}</span><span>高显眼: ${rep.highCount}</span><span>中关注: ${rep.mediumCount}</span>`;

  const tbody = $('auditSignalsBody');
  if (!sigCount) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:24px;color:var(--text-muted)">当前窗口未检测到异常特征</td></tr>`;
    return;
  }
  tbody.innerHTML = rep.signals.map((s) => `
    <tr>
      <td><span class="tag ${s.severity}">${s.severity === 'high' ? '高显眼' : s.severity === 'medium' ? '中关注' : '提示'}</span></td>
      <td><strong>${escapeHtml(s.ruleLabel)}</strong></td>
      <td>${escapeHtml(s.processName)}</td>
      <td style="font-family:var(--mono)">${escapeHtml(s.target)}</td>
      <td class="wrap-cell" style="font-family:var(--mono);font-size:11.5px">${escapeHtml(s.evidence)}</td>
      <td class="wrap-cell muted">${escapeHtml(s.explanation)}</td>
      <td><button class="btn btn-xs" data-af="${escapeHtml(s.filterTerm)}">核查 →</button></td>
    </tr>
  `).join('');
  tbody.querySelectorAll('[data-af]').forEach((btn) => {
    btn.addEventListener('click', () => jumpToPacketsWithFilter({ search: btn.dataset.af, process: '', pid: 0, direction: 'all' }));
  });
}

async function fetchPackets() {
  const qs = new URLSearchParams();
  if (state.filters.direction) qs.set('direction', state.filters.direction);
  if (state.filters.protocol) qs.set('protocol', state.filters.protocol);
  if (state.filters.search) qs.set('search', state.filters.search);
  if (state.filters.process) qs.set('process', state.filters.process);
  if (state.filters.pid) qs.set('pid', String(state.filters.pid));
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
  if (f.direction === 'proxy') {
    if (!p.isProxyLocal) return false;
  } else if (f.direction && f.direction !== 'all') {
    if (p.isProxyLocal || p.direction !== f.direction) return false;
  }
  if (f.protocol && p.protocol.toUpperCase() !== f.protocol.toUpperCase() && p.transport.toUpperCase() !== f.protocol.toUpperCase()) return false;
  if (f.pid > 0 && p.pid !== f.pid) return false;
  if (f.process && !(p.processName || '').toLowerCase().includes(f.process.toLowerCase())) return false;
  if (f.search) {
    const hay = `${p.processName} ${p.pid} ${p.interfaceName || ''} ${p.domain || ''} ${p.srcIp} ${p.dstIp} ${p.srcPort} ${p.dstPort} ${p.protocol} ${p.summary || ''} ${p.payloadPreview || ''}`.toLowerCase();
    if (!hay.includes(f.search.toLowerCase())) return false;
  }
  return true;
}

function renderPacketTable() {
  const tbody = $('pktTableBody');
  $('pktShownCount').textContent = String(state.packets.length);
  if (!state.packets.length) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:26px;color:var(--text-dim)">当前条件下暂无记录</td></tr>`;
    return;
  }
  tbody.innerHTML = state.packets.map((p) => {
    const selected = p.id === state.selectedPacketId ? 'selected' : '';
    const destPrimary = p.domain || p.remoteIp;
    const destSub = p.domain && p.domain !== p.remoteIp ? `${p.remoteIp}:${p.remotePort}` : `:${p.remotePort}`;
    const dirBadge = p.isProxyLocal
      ? '<span class="tag proxy">本地代理</span>'
      : p.direction === 'out'
      ? '<span class="tag out">OUT ↑</span>'
      : '<span class="tag in">IN ↓</span>';
    const sizeText = p.sizeEstimated ? '<span class="muted">仅连接</span>' : formatBytes(p.size);

    return `
      <tr class="${selected}" data-pkt-id="${p.id}">
        <td style="font-family:var(--mono);color:var(--text-muted)">${formatTime(p.timestamp)}</td>
        <td>${dirBadge}</td>
        <td><strong>${escapeHtml(p.processName)}</strong> <span class="muted">${p.pid || ''}</span></td>
        <td><span class="tag accent">${escapeHtml(p.protocol)}</span></td>
        <td class="dest-cell" title="${escapeHtml(destPrimary)} (${escapeHtml(destSub)})">
          <strong>${escapeHtml(destPrimary)}</strong> <span class="muted">${escapeHtml(destSub)}</span>
        </td>
        <td class="num">${sizeText}</td>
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
  $('inspTitle').textContent = `记录 #${id}`;
  $('inspectorBody').innerHTML = `<div class="empty-state"><div class="muted">加载中...</div></div>`;
  try {
    const res = await fetch(`/api/packets/${id}`);
    if (!res.ok) {
      $('inspectorBody').innerHTML = `<div class="empty-state"><div>该记录已从缓冲区淘汰</div></div>`;
      return;
    }
    const detail = await res.json();
    renderPacketInspector($('inspectorBody'), detail, {
      onFilterProcess: (proc, pid) => jumpToPacketsWithFilter({ process: proc, pid: pid || 0, direction: 'all' }),
      onFilterDomain: (dom) => jumpToPacketsWithFilter({ search: dom, direction: 'all' }),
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
  $('pktProtoSelect').value = state.filters.protocol || '';
  $('pktSearch').value = state.filters.search || '';

  const tags = [];
  if (state.filters.process) {
    tags.push({ label: `进程: ${state.filters.process}`, clear: () => { state.filters.process = ''; state.filters.pid = 0; } });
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
