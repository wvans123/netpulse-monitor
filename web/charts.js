export function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let v = bytes;
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024;
    idx++;
  }
  return (v >= 100 || idx === 0 ? v.toFixed(0) : v.toFixed(1)) + ' ' + units[idx];
}

export function formatRate(bps) {
  if (!bps || bps <= 0) return '0 B/s';
  return formatBytes(bps) + '/s';
}

export function formatTime(tsMs) {
  const d = new Date(tsMs);
  const pad = (n, w = 2) => String(n).padStart(w, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

export function formatShortTime(tsMs) {
  const d = new Date(tsMs);
  const pad = (n) => String(n).padStart(2, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function setupCanvas(canvas) {
  const rect = canvas.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return null;
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const w = Math.round(rect.width * dpr);
  const h = Math.round(rect.height * dpr);
  if (canvas.width !== w || canvas.height !== h) {
    canvas.width = w;
    canvas.height = h;
  }
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, width: rect.width, height: rect.height };
}

export function drawSparkline(canvas, values, color, maxVal = 100) {
  const info = setupCanvas(canvas);
  if (!info) return;
  const { ctx, width, height } = info;
  ctx.clearRect(0, 0, width, height);

  if (!values || values.length < 2) return;
  const padY = 4;
  const usableH = height - padY * 2;
  const ceiling = Math.max(maxVal, ...values, 1);

  const stepX = width / (values.length - 1);
  ctx.beginPath();
  values.forEach((v, i) => {
    const x = i * stepX;
    const y = height - padY - (Math.min(v, ceiling) / ceiling) * usableH;
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });

  ctx.strokeStyle = color;
  ctx.lineWidth = 1.75;
  ctx.lineJoin = 'round';
  ctx.stroke();

  // Gradient fill
  ctx.lineTo(width, height);
  ctx.lineTo(0, height);
  ctx.closePath();
  const grad = ctx.createLinearGradient(0, 0, 0, height);
  grad.addColorStop(0, color + '44');
  grad.addColorStop(1, color + '03');
  ctx.fillStyle = grad;
  ctx.fill();
}

export function drawDualSparkline(canvas, valsA, valsB, colorA, colorB) {
  const info = setupCanvas(canvas);
  if (!info) return;
  const { ctx, width, height } = info;
  ctx.clearRect(0, 0, width, height);
  if (!valsA || valsA.length < 2) return;

  const ceiling = Math.max(1024, ...valsA, ...valsB) * 1.1;
  const padY = 4;
  const usableH = height - padY * 2;
  const stepX = width / (valsA.length - 1);

  const drawOne = (vals, color, fillAlpha) => {
    ctx.beginPath();
    vals.forEach((v, i) => {
      const x = i * stepX;
      const y = height - padY - (v / ceiling) * usableH;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.6;
    ctx.stroke();
    ctx.lineTo(width, height);
    ctx.lineTo(0, height);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, 0, 0, height);
    grad.addColorStop(0, color + fillAlpha);
    grad.addColorStop(1, color + '02');
    ctx.fillStyle = grad;
    ctx.fill();
  };

  drawOne(valsB, colorB, '24');
  drawOne(valsA, colorA, '38');
}

export function drawTimeSeriesChart(canvas, history, series, opts = {}) {
  const info = setupCanvas(canvas);
  if (!info) return;
  const { ctx, width, height } = info;
  ctx.clearRect(0, 0, width, height);

  const padL = opts.padL ?? 52;
  const padR = 14;
  const padT = 12;
  const padB = 24;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  if (plotW <= 10 || plotH <= 10) return;

  let maxVal = opts.fixedMax || 100;
  if (!opts.fixedMax) {
    let peak = 1024;
    for (const pt of history) {
      for (const s of series) {
        const v = pt[s.key] || 0;
        if (v > peak) peak = v;
      }
    }
    maxVal = peak * 1.18;
  }

  // Horizontal grid lines + Y labels
  const gridSteps = 4;
  ctx.font = '11px ui-monospace, SFMono-Regular, Consolas, monospace';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';

  for (let i = 0; i <= gridSteps; i++) {
    const ratio = i / gridSteps;
    const y = padT + plotH * (1 - ratio);
    const val = maxVal * ratio;

    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(padL + plotW, y);
    ctx.strokeStyle = i === 0 ? 'rgba(148,163,184,0.22)' : 'rgba(148,163,184,0.09)';
    ctx.lineWidth = 1;
    ctx.stroke();

    ctx.fillStyle = '#64748b';
    const label = opts.yFormatter ? opts.yFormatter(val) : `${Math.round(val)}%`;
    ctx.fillText(label, padL - 7, y);
  }

  if (!history || history.length < 2) {
    ctx.fillStyle = '#64748b';
    ctx.textAlign = 'center';
    ctx.fillText('正在采集实时曲线数据...', padL + plotW / 2, padT + plotH / 2);
    return;
  }

  // X time labels
  ctx.textAlign = 'center';
  ctx.textBaseline = 'top';
  const tickCount = Math.min(5, history.length);
  for (let i = 0; i < tickCount; i++) {
    const idx = Math.floor((i / (tickCount - 1)) * (history.length - 1));
    const x = padL + (idx / (history.length - 1)) * plotW;
    ctx.fillStyle = '#64748b';
    ctx.fillText(formatShortTime(history[idx].t), x, padT + plotH + 7);
  }

  // Series lines + soft fills
  for (const s of series) {
    ctx.beginPath();
    history.forEach((pt, idx) => {
      const v = Math.min(pt[s.key] || 0, maxVal);
      const x = padL + (idx / (history.length - 1)) * plotW;
      const y = padT + plotH * (1 - v / maxVal);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = s.color;
    ctx.lineWidth = 2;
    ctx.lineJoin = 'round';
    ctx.stroke();

    if (s.fill) {
      ctx.lineTo(padL + plotW, padT + plotH);
      ctx.lineTo(padL, padT + plotH);
      ctx.closePath();
      const grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
      grad.addColorStop(0, s.color + '30');
      grad.addColorStop(1, s.color + '02');
      ctx.fillStyle = grad;
      ctx.fill();
    }
  }
}
