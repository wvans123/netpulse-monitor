import { escapeHtml, formatBytes, formatTime } from './charts.js';

export function renderPacketInspector(container, detail, callbacks = {}) {
  if (!detail) {
    container.innerHTML = `
      <div class="empty-state">
        <div>点击左侧任意数据包</div>
        <div class="muted-xs">查看源进程路径、出口网卡、TLS SNI、DNS/HTTP 解码、UTF-8 明文及 Hex+ASCII 字节内容</div>
      </div>
    `;
    return;
  }

  const dirLabel = detail.direction === 'out' ? '出口 OUT ↑' : '入口 IN ↓';
  const domainLine = detail.domain
    ? `${escapeHtml(detail.domain)} (${escapeHtml(detail.remoteIp)}:${detail.remotePort})`
    : `${escapeHtml(detail.remoteIp)}:${detail.remotePort}`;
  const geoLine = `${escapeHtml(detail.geo?.country || '未知')} · ${escapeHtml(detail.geo?.org || '')}`;

  let l7Html = '';
  if (detail.decoded?.tls) {
    const t = detail.decoded.tls;
    l7Html = `
      <div class="insp-block">
        <div class="insp-head"><span>TLS / HTTPS 解析</span><span class="muted-xs">${escapeHtml(t.version || '')}</span></div>
        <div class="kv-grid">
          <div class="kv-k">记录类型</div><div class="kv-v">${escapeHtml(t.recordType)}</div>
          ${t.sni ? `<div class="kv-k">目标域名 (SNI)</div><div class="kv-v accent-blue">${escapeHtml(t.sni)}</div>` : ''}
          ${t.alpn?.length ? `<div class="kv-k">ALPN</div><div class="kv-v">${escapeHtml(t.alpn.join(', '))}</div>` : ''}
          ${t.cipherSuites ? `<div class="kv-k">加密套件</div><div class="kv-v">${t.cipherSuites} 项</div>` : ''}
          <div class="kv-k">说明</div><div class="kv-v" style="color:var(--text-muted)">${t.recordType === 'ClientHello' ? '握手阶段明文包含目标 SNI，无需装证书即可识别' : '应用数据已加密，下方为密文字节'}</div>
        </div>
      </div>
    `;
  } else if (detail.decoded?.dns) {
    const d = detail.decoded.dns;
    l7Html = `
      <div class="insp-block">
        <div class="insp-head"><span>DNS 解析记录</span><span class="muted-xs">${d.isResponse ? 'Response' : 'Query'}</span></div>
        <div class="kv-grid">
          <div class="kv-k">状态</div><div class="kv-v">0x${(d.txId || 0).toString(16)} · ${escapeHtml(d.rcode || 'NOERROR')}</div>
          <div class="kv-k">查询</div><div class="kv-v">${escapeHtml((d.questions || []).join('\n') || '-')}</div>
          ${d.answers?.length ? `<div class="kv-k">返回</div><div class="kv-v accent-in">${escapeHtml(d.answers.join('\n'))}</div>` : ''}
        </div>
      </div>
    `;
  } else if (detail.decoded?.http) {
    const h = detail.decoded.http;
    const hdrEntries = Object.entries(h.headers || {})
      .map(([k, v]) => `<div class="kv-k">${escapeHtml(k)}</div><div class="kv-v">${escapeHtml(v)}</div>`)
      .join('');
    l7Html = `
      <div class="insp-block">
        <div class="insp-head"><span>HTTP 明文内容</span><span class="muted-xs">${escapeHtml(h.version || 'HTTP/1.1')}</span></div>
        <div class="kv-grid">
          ${h.isResponse
            ? `<div class="kv-k">状态</div><div class="kv-v accent-in">${escapeHtml(h.status)}</div>`
            : `<div class="kv-k">请求</div><div class="kv-v accent-out">${escapeHtml(h.method)} ${escapeHtml(h.path)}</div>`
          }
          ${hdrEntries}
        </div>
      </div>
    `;
  }

  let l34Html = '';
  if (detail.decoded?.ip || detail.decoded?.transport) {
    const ip = detail.decoded.ip;
    const tr = detail.decoded.transport;
    l34Html = `
      <div class="insp-block">
        <div class="insp-head"><span>IP / 传输层</span><span class="muted-xs">${escapeHtml(detail.transport)}</span></div>
        <div class="kv-grid">
          ${ip ? `<div class="kv-k">IP 头部</div><div class="kv-v">IPv${ip.version} · TTL=${ip.ttl} · Total=${ip.totalLen}B ${ip.flags ? '· ' + escapeHtml(ip.flags) : ''}</div>` : ''}
          ${tr?.protocol === 'TCP'
            ? `<div class="kv-k">TCP 字段</div><div class="kv-v">[${escapeHtml(tr.flags)}] · Win=${tr.window} · Seq=${tr.seq}</div>`
            : `<div class="kv-k">端口</div><div class="kv-v">${detail.srcPort} → ${detail.dstPort}</div>`
          }
        </div>
      </div>
    `;
  }

  const hasPayload = detail.capturedBytes > 0;
  const textPayload = hasPayload ? detail.payloadText : '(无应用层载荷，如纯 TCP 握手/ACK 帧)';
  const hexPayload = hasPayload && detail.payloadHex?.length ? detail.payloadHex.join('\n') : '(无载荷字节)';
  const jsonPayload = JSON.stringify(detail, null, 2);

  container.innerHTML = `
    <div class="insp-block">
      <div class="insp-head">
        <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">
          <span class="tag ${detail.isProxyLocal ? 'proxy' : detail.direction}">${detail.isProxyLocal ? '本地代理' : dirLabel}</span>
          <span class="tag accent">${escapeHtml(detail.protocol)}</span>
          <span class="tag">${detail.sizeEstimated ? '仅连接记录(需管理员)' : formatBytes(detail.size) + ' (' + detail.size + ' B)'}</span>
          ${detail.interfaceName ? `<span class="tag">${escapeHtml(detail.interfaceName)}</span>` : ''}
        </div>
        <span class="muted-xs">${formatTime(detail.timestamp)}</span>
      </div>
      <div class="kv-grid">
        <div class="kv-k">端点路径</div>
        <div class="kv-v">${escapeHtml(detail.srcIp)}:${detail.srcPort} → ${escapeHtml(detail.dstIp)}:${detail.dstPort}</div>
        <div class="kv-k">来源进程</div>
        <div class="kv-v">
          <strong>${escapeHtml(detail.processName)}</strong> (PID ${detail.pid || '-'})
          ${detail.processName ? `<button class="btn-clean btn-xs" id="inspFilterProc" style="margin-left:6px">只看此进程</button>` : ''}
        </div>
        ${detail.processPath ? `<div class="kv-k">程序路径</div><div class="kv-v" style="color:var(--text-muted)">${escapeHtml(detail.processPath)}</div>` : ''}
        <div class="kv-k">目标地址</div>
        <div class="kv-v">
          ${domainLine}
          <button class="btn-clean btn-xs" id="inspFilterDest" style="margin-left:6px">只看此目标</button>
        </div>
        <div class="kv-k">归属地</div>
        <div class="kv-v">${geoLine}</div>
      </div>
    </div>

    ${l7Html}
    ${l34Html}

    <div class="insp-block">
      <div class="insp-head">
        <span>载荷内容 (${detail.capturedBytes} B${detail.truncated ? ' · 已截断' : ''})</span>
        <button class="btn-clean btn-xs" id="btnCopyPayload">复制</button>
      </div>
      <div class="payload-tabs">
        <button class="payload-tab active" data-ptab="text">明文 / UTF-8</button>
        <button class="payload-tab" data-ptab="hex">Hex + ASCII</button>
        <button class="payload-tab" data-ptab="json">JSON</button>
      </div>
      <pre class="code-viewer" id="payloadViewer"></pre>
    </div>
  `;

  const viewer = container.querySelector('#payloadViewer');
  const setTab = (tab) => {
    container.querySelectorAll('.payload-tab').forEach((b) => b.classList.toggle('active', b.dataset.ptab === tab));
    viewer.classList.toggle('hex-view', tab === 'hex');
    if (tab === 'text') viewer.textContent = textPayload;
    else if (tab === 'hex') viewer.textContent = hexPayload;
    else viewer.textContent = jsonPayload;
  };

  const defaultTab = (detail.protocol === 'TLS' && detail.decoded?.tls?.recordType === 'ApplicationData') || detail.protocol === 'QUIC'
    ? 'hex'
    : 'text';
  setTab(defaultTab);

  container.querySelectorAll('.payload-tab').forEach((btn) => {
    btn.addEventListener('click', () => setTab(btn.dataset.ptab));
  });

  const copyBtn = container.querySelector('#btnCopyPayload');
  copyBtn?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(viewer.textContent);
      copyBtn.textContent = '已复制 ✓';
      setTimeout(() => { copyBtn.textContent = '复制'; }, 1200);
    } catch {
      copyBtn.textContent = '失败';
    }
  });

  container.querySelector('#inspFilterProc')?.addEventListener('click', () => {
    if (callbacks.onFilterProcess) callbacks.onFilterProcess(detail.processName, detail.pid);
  });
  container.querySelector('#inspFilterDest')?.addEventListener('click', () => {
    if (callbacks.onFilterDomain) callbacks.onFilterDomain(detail.domain || detail.remoteIp);
  });
}
