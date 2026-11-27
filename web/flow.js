import { escapeHtml, formatBytes } from './charts.js';

const PROC_PALETTE = ['#3b82f6', '#6366f1', '#0ea5e9', '#14b8a6', '#10b981', '#f59e0b', '#8b5cf6', '#ec4899', '#64748b'];
const REG_PALETTE = {
  LAN: '#10b981',
  Cloud: '#3b82f6',
  CDN: '#8b5cf6',
  Internet: '#f59e0b',
  Multicast: '#94a3b8',
  Loopback: '#64748b',
};

export class SankeyFlowRenderer {
  constructor(canvas, tooltipEl, onNodeClick) {
    this.canvas = canvas;
    this.tooltip = tooltipEl;
    this.onNodeClick = onNodeClick;
    this.data = null;
    this.layout = null;
    this.hoveredNode = null;
    this.hoveredLink = null;
    this.mouseX = 0;
    this.mouseY = 0;
    this.bindEvents();
  }

  setData(graph) {
    this.data = graph;
    this.computeLayout();
    this.render();
  }

  bindEvents() {
    this.canvas.addEventListener('mousemove', (e) => {
      const rect = this.canvas.getBoundingClientRect();
      this.mouseX = e.clientX - rect.left;
      this.mouseY = e.clientY - rect.top;
      this.hitTest(this.mouseX, this.mouseY);
      this.render();
    });

    this.canvas.addEventListener('mouseleave', () => {
      this.hoveredNode = null;
      this.hoveredLink = null;
      if (this.tooltip) this.tooltip.classList.add('hidden');
      this.render();
    });

    this.canvas.addEventListener('click', () => {
      if (this.hoveredNode && this.onNodeClick) {
        this.onNodeClick(this.hoveredNode);
      }
    });
  }

  computeLayout() {
    const rect = this.canvas.getBoundingClientRect();
    if (!this.data || rect.width < 120 || rect.height < 120) {
      this.layout = null;
      return;
    }

    const width = rect.width;
    const height = rect.height;
    const padX = 16;
    const padTop = 30;
    const padBottom = 14;
    const usableH = height - padTop - padBottom;
    const nodeW = 8;

    const colX = [
      padX + Math.min(156, width * 0.19),
      width * 0.51,
      width - padX - Math.min(165, width * 0.21),
    ];

    const placeColumn = (nodes, colIdx) => {
      if (!nodes || nodes.length === 0) return [];
      const gap = Math.max(5, Math.min(10, usableH / (nodes.length * 4)));
      const totalGap = gap * Math.max(0, nodes.length - 1);
      const minH = 14;
      const availH = Math.max(nodes.length * minH, usableH - totalGap);
      const sumBytes = nodes.reduce((a, n) => a + Math.max(n.bytes, 1), 0);

      const rawHeights = nodes.map((n) => Math.max(minH, (Math.max(n.bytes, 1) / sumBytes) * availH));
      const rawSum = rawHeights.reduce((a, h) => a + h, 0);
      const scale = (usableH - totalGap) / Math.max(rawSum, 1);

      let y = padTop;
      return nodes.map((n, idx) => {
        const h = Math.max(8, rawHeights[idx] * scale);
        let color = '#6366f1';
        if (colIdx === 0) color = PROC_PALETTE[idx % PROC_PALETTE.length];
        else if (colIdx === 2) color = REG_PALETTE[n.category] || '#3b82f6';

        const box = { ...n, col: colIdx, x: colX[colIdx], y, w: nodeW, h, color, outOffset: 0, inOffset: 0 };
        y += h + gap;
        return box;
      });
    };

    const procBoxes = placeColumn(this.data.processes || [], 0);
    const destBoxes = placeColumn(this.data.destinations || [], 1);
    const regBoxes = placeColumn(this.data.regions || [], 2);

    const nodeMap = new Map();
    [...procBoxes, ...destBoxes, ...regBoxes].forEach((n) => nodeMap.set(n.id, n));

    const buildRibbons = (links) => {
      if (!links) return [];
      const outTotals = new Map();
      const inTotals = new Map();
      for (const l of links) {
        outTotals.set(l.source, (outTotals.get(l.source) || 0) + Math.max(l.bytes, 1));
        inTotals.set(l.target, (inTotals.get(l.target) || 0) + Math.max(l.bytes, 1));
      }
      const ribbons = [];
      for (const l of links) {
        const src = nodeMap.get(l.source);
        const dst = nodeMap.get(l.target);
        if (!src || !dst) continue;
        const wBytes = Math.max(l.bytes, 1);
        const sh = Math.max(2, (wBytes / Math.max(outTotals.get(l.source), 1)) * src.h);
        const dh = Math.max(2, (wBytes / Math.max(inTotals.get(l.target), 1)) * dst.h);
        const sy0 = src.y + src.outOffset;
        const dy0 = dst.y + dst.inOffset;
        src.outOffset += sh;
        dst.inOffset += dh;
        ribbons.push({
          ...l,
          srcNode: src,
          dstNode: dst,
          x0: src.x + src.w,
          y0: sy0 + sh / 2,
          x1: dst.x,
          y1: dy0 + dh / 2,
          thickness: Math.max(2, Math.min(sh, dh, 26)),
          sh,
          dh,
          sy0,
          dy0,
        });
      }
      return ribbons;
    };

    this.layout = {
      width,
      height,
      colX,
      nodes: [...procBoxes, ...destBoxes, ...regBoxes],
      ribbons: [...buildRibbons(this.data.procToDest), ...buildRibbons(this.data.destToRegion)],
    };
  }

  hitTest(mx, my) {
    if (!this.layout) return;
    this.hoveredNode = null;
    this.hoveredLink = null;

    for (const n of this.layout.nodes) {
      let xMin = n.x - 4;
      let xMax = n.x + n.w + 4;
      if (n.col === 0) xMin = 4;
      else if (n.col === 1) { xMin = n.x - 75; xMax = n.x + n.w + 75; }
      else if (n.col === 2) xMax = this.layout.width - 4;

      if (mx >= xMin && mx <= xMax && my >= n.y - 2 && my <= n.y + n.h + 2) {
        this.hoveredNode = n;
        break;
      }
    }

    if (!this.hoveredNode) {
      for (const r of this.layout.ribbons) {
        if (mx >= r.x0 && mx <= r.x1) {
          const t = (mx - r.x0) / Math.max(1, r.x1 - r.x0);
          const cy = cubicY(r.y0, r.y1, t);
          if (Math.abs(my - cy) <= Math.max(5, r.thickness / 2 + 2)) {
            this.hoveredLink = r;
            break;
          }
        }
      }
    }
    this.updateTooltip();
  }

  updateTooltip() {
    if (!this.tooltip || !this.layout) return;
    if (!this.hoveredNode && !this.hoveredLink) {
      this.tooltip.classList.add('hidden');
      return;
    }

    if (this.hoveredNode) {
      const n = this.hoveredNode;
      const role = n.col === 0 ? '本地进程' : n.col === 1 ? '目标地址' : '归属组织';
      this.tooltip.innerHTML = `
        <div style="font-size:10.5px;color:var(--text-dim)">${role}</div>
        <div style="font-weight:700;margin:2px 0">${escapeHtml(n.label)}</div>
        ${n.subLabel ? `<div style="font-size:11px;color:var(--text-muted);font-family:var(--mono)">${escapeHtml(n.subLabel)}</div>` : ''}
        <div style="margin-top:6px;font-family:var(--mono);font-size:11px;display:flex;gap:12px">
          <span>流量 <strong>${formatBytes(n.bytes)}</strong></span>
          <span>${n.packets} 包</span>
        </div>
        <div style="margin-top:4px;font-size:10.5px;color:var(--accent)">点击查看相关抓包 →</div>
      `;
    } else if (this.hoveredLink) {
      const r = this.hoveredLink;
      this.tooltip.innerHTML = `
        <div style="font-weight:600">${escapeHtml(r.srcNode.label)} → ${escapeHtml(r.dstNode.label)}</div>
        <div style="margin-top:4px;font-family:var(--mono);font-size:11px;color:var(--text-muted)">
          ${formatBytes(r.bytes)} · ${r.packets} 包
        </div>
      `;
    }

    this.tooltip.classList.remove('hidden');
    const tipW = this.tooltip.offsetWidth || 210;
    const tipH = this.tooltip.offsetHeight || 86;
    let left = this.mouseX + 14;
    let top = this.mouseY + 14;
    if (left + tipW > this.layout.width - 8) left = Math.max(8, this.mouseX - tipW - 14);
    if (top + tipH > this.layout.height - 8) top = Math.max(8, this.mouseY - tipH - 14);
    this.tooltip.style.left = `${left}px`;
    this.tooltip.style.top = `${top}px`;
  }

  render() {
    const rect = this.canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const cw = Math.round(rect.width * dpr);
    const ch = Math.round(rect.height * dpr);
    if (this.canvas.width !== cw || this.canvas.height !== ch) {
      this.canvas.width = cw;
      this.canvas.height = ch;
      this.computeLayout();
    } else if (!this.layout && this.data) {
      this.computeLayout();
    }

    const isLight = document.body.classList.contains('theme-light');
    const textMain = isLight ? '#141821' : '#e6e8ee';
    const textMuted = isLight ? '#5a6375' : '#9198a8';
    const pillBg = isLight ? 'rgba(255,255,255,0.88)' : 'rgba(19,21,26,0.85)';

    const ctx = this.canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, rect.width, rect.height);

    if (!this.layout || this.layout.nodes.length === 0) {
      ctx.fillStyle = textMuted;
      ctx.font = '12.5px -apple-system, BlinkMacSystemFont, "Microsoft YaHei", sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('等待捕获实时流量后自动绘制流向图...', rect.width / 2, rect.height / 2);
      return;
    }

    const { colX, nodes, ribbons } = this.layout;

    // Minimal column labels
    ctx.font = '600 11px -apple-system, BlinkMacSystemFont, "Microsoft YaHei", sans-serif';
    ctx.fillStyle = textMuted;
    ctx.textAlign = 'right';
    ctx.fillText('本地进程', colX[0] + 8, 15);
    ctx.textAlign = 'center';
    ctx.fillText('目标域名 / IP', colX[1] + 4, 15);
    ctx.textAlign = 'left';
    ctx.fillText('归属地 / 组织', colX[2], 15);

    const activeSet = new Set();
    if (this.hoveredNode) {
      activeSet.add(this.hoveredNode.id);
      for (const r of ribbons) {
        if (r.source === this.hoveredNode.id || r.target === this.hoveredNode.id) {
          activeSet.add(r.source);
          activeSet.add(r.target);
        }
      }
      for (const r of ribbons) {
        if (this.hoveredNode.col === 0 && activeSet.has(r.source) && r.srcNode.col === 1) activeSet.add(r.target);
        if (this.hoveredNode.col === 2 && activeSet.has(r.target) && r.dstNode.col === 1) activeSet.add(r.source);
      }
    } else if (this.hoveredLink) {
      activeSet.add(this.hoveredLink.source);
      activeSet.add(this.hoveredLink.target);
    }
    const hasHover = activeSet.size > 0;

    // Clean flat translucent ribbons (no visual noise)
    for (const r of ribbons) {
      const isHi = !hasHover || (this.hoveredLink ? r === this.hoveredLink : activeSet.has(r.source) && activeSet.has(r.target));
      const mx = (r.x0 + r.x1) / 2;
      ctx.beginPath();
      ctx.moveTo(r.x0, r.sy0);
      ctx.bezierCurveTo(mx, r.sy0, mx, r.dy0, r.x1, r.dy0);
      ctx.lineTo(r.x1, r.dy0 + r.dh);
      ctx.bezierCurveTo(mx, r.dy0 + r.dh, mx, r.sy0 + r.sh, r.x0, r.sy0 + r.sh);
      ctx.closePath();

      const grad = ctx.createLinearGradient(r.x0, 0, r.x1, 0);
      const alpha = isHi ? (hasHover ? '66' : '30') : '0c';
      grad.addColorStop(0, r.srcNode.color + alpha);
      grad.addColorStop(1, r.dstNode.color + alpha);
      ctx.fillStyle = grad;
      ctx.fill();
    }

    // Nodes & labels
    for (const n of nodes) {
      const active = !hasHover || activeSet.has(n.id);
      ctx.globalAlpha = active ? 1 : 0.25;
      ctx.fillStyle = n.color;
      roundRect(ctx, n.x, n.y, n.w, n.h, 2.5);
      ctx.fill();

      const labelY = n.y + n.h / 2;
      ctx.textBaseline = 'middle';

      if (n.col === 0) {
        ctx.textAlign = 'right';
        ctx.font = '500 11.5px -apple-system, BlinkMacSystemFont, "Microsoft YaHei", sans-serif';
        ctx.fillStyle = textMain;
        ctx.fillText(truncateLabel(n.label, 20), n.x - 8, n.h > 22 ? labelY - 5 : labelY);
        if (n.h > 22) {
          ctx.font = '10px ui-monospace, Consolas, monospace';
          ctx.fillStyle = textMuted;
          ctx.fillText(formatBytes(n.bytes), n.x - 8, labelY + 7);
        }
      } else if (n.col === 1) {
        const text = truncateLabel(n.label, 25);
        ctx.font = '500 11px ui-monospace, Consolas, monospace';
        const tw = ctx.measureText(text).width;
        ctx.fillStyle = pillBg;
        roundRect(ctx, n.x + n.w / 2 - tw / 2 - 5, labelY - 8, tw + 10, 16, 4);
        ctx.fill();
        ctx.textAlign = 'center';
        ctx.fillStyle = textMain;
        ctx.fillText(text, n.x + n.w / 2, labelY);
      } else {
        ctx.textAlign = 'left';
        ctx.font = '500 11.5px -apple-system, BlinkMacSystemFont, "Microsoft YaHei", sans-serif';
        ctx.fillStyle = textMain;
        ctx.fillText(truncateLabel(n.label, 20), n.x + n.w + 8, n.h > 22 ? labelY - 5 : labelY);
        if (n.h > 22) {
          ctx.font = '10px ui-monospace, Consolas, monospace';
          ctx.fillStyle = textMuted;
          ctx.fillText(formatBytes(n.bytes), n.x + n.w + 8, labelY + 7);
        }
      }
      ctx.globalAlpha = 1;
    }
  }
}

function cubicY(y0, y1, t) {
  const u = 1 - t;
  return u * u * u * y0 + 3 * u * u * t * y0 + 3 * u * t * t * y1 + t * t * t * y1;
}

function roundRect(ctx, x, y, w, h, r) {
  const rr = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + rr, y);
  ctx.arcTo(x + w, y, x + w, y + h, rr);
  ctx.arcTo(x + w, y + h, x, y + h, rr);
  ctx.arcTo(x, y + h, x, y, rr);
  ctx.arcTo(x, y, x + w, y, rr);
  ctx.closePath();
}

function truncateLabel(s, max) {
  if (!s) return '';
  return s.length > max ? s.slice(0, max - 1) + '…' : s;
}
