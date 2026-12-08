(() => {
  const terrainCanvas = document.getElementById('terrain-canvas');
  const ctx = terrainCanvas.getContext('2d');
  const fresnelCanvas = document.getElementById('fresnel-canvas');
  const fctx = fresnelCanvas.getContext('2d');

  let terrain = null;
  let terrainBitmap = null;
  let nodes = [];
  let roadways = [];
  let simResult = null;
  let activeProtoIdx = 2; // 0=Flood, 1=MeshCore, 2=Anchor-Beaconed
  let playing = true;
  let tickFloat = 0;
  let mode = 'heatmap'; // 'heatmap' | 'inspect' | 'move'
  let heatmapUserIdx = null;
  let selectedNodes = [];
  let movingRepeaterIdx = null;
  let customRepeaters = null;

  const scrubber = document.getElementById('scrubber');
  const timeLabel = document.getElementById('time-label');
  const btnPlay = document.getElementById('btn-play');
  const selSpeed = document.getElementById('sel-speed');
  const mapHint = document.getElementById('map-hint');

  function elevColor(t) {
    // Topographic dark-mode hypsometric ramp (canyon deep blue-slate -> valley green -> ridge ochre -> peak light)
    const stops = [
      [0.0, [20, 38, 52]],
      [0.3, [29, 64, 58]],
      [0.6, [66, 86, 62]],
      [0.85, [118, 102, 74]],
      [1.0, [175, 162, 138]],
    ];
    for (let i = 0; i < stops.length - 1; i++) {
      const [t0, c0] = stops[i];
      const [t1, c1] = stops[i + 1];
      if (t >= t0 && t <= t1) {
        const f = (t - t0) / (t1 - t0);
        return [
          Math.round(c0[0] + (c1[0] - c0[0]) * f),
          Math.round(c0[1] + (c1[1] - c0[1]) * f),
          Math.round(c0[2] + (c1[2] - c0[2]) * f),
        ];
      }
    }
    return [175, 162, 138];
  }

  function buildTerrainBitmap() {
    if (!terrain) return;
    const off = document.createElement('canvas');
    off.width = terrain.cols;
    off.height = terrain.rows;
    const octx = off.getContext('2d');
    const img = octx.createImageData(terrain.cols, terrain.rows);
    const span = Math.max(1, terrain.max_elev_m - terrain.min_elev_m);

    for (let r = 0; r < terrain.rows; r++) {
      for (let c = 0; c < terrain.cols; c++) {
        const e = terrain.elevations_m[r * terrain.cols + c];
        const eR = terrain.elevations_m[r * terrain.cols + Math.min(c + 1, terrain.cols - 1)];
        const eD = terrain.elevations_m[Math.min(r + 1, terrain.rows - 1) * terrain.cols + c];
        const slope = (eR - e) * 0.7 + (eD - e) * 0.7;
        const shade = Math.max(0.65, Math.min(1.25, 1.0 - slope * 0.04));
        const t = (e - terrain.min_elev_m) / span;
        let [R, G, B] = elevColor(t);
        // Subtle contour line every 20m
        if (Math.abs(e % 20) < 1.1) {
          R = Math.max(0, R - 20);
          G = Math.max(0, G - 20);
          B = Math.max(0, B - 20);
        }
        const idx = (r * terrain.cols + c) * 4;
        img.data[idx] = Math.min(255, R * shade);
        img.data[idx + 1] = Math.min(255, G * shade);
        img.data[idx + 2] = Math.min(255, B * shade);
        img.data[idx + 3] = 255;
      }
    }
    octx.putImageData(img, 0, 0);
    terrainBitmap = off;
  }

  function toPx(x_m, y_m) {
    return [
      (x_m / terrain.width_m) * terrainCanvas.width,
      (y_m / terrain.height_m) * terrainCanvas.height,
    ];
  }

  function toMeters(px, py) {
    return [
      (px / terrainCanvas.width) * terrain.width_m,
      (py / terrainCanvas.height) * terrain.height_m,
    ];
  }

  function renderMetricsTable() {
    if (!simResult) return;
    const [f, m, a] = simResult.runs.map((r) => r.summary);
    const fmtCu = (v) => (v == null ? 'N/A' : `${(v / 1000).toFixed(1)}s`);
    const rows = [
      ['Channel Util %', `${f.channel_util_pct.toFixed(1)}%`, `${m.channel_util_pct.toFixed(1)}%`, `${a.channel_util_pct.toFixed(2)}%`],
      ['Beacon Airtime %', '0.00%', '0.00%', `${a.beacon_airtime_pct.toFixed(3)}%`],
      ['Delivery Ratio (PDR)', `${f.delivery_ratio_pct.toFixed(1)}%`, `${m.delivery_ratio_pct.toFixed(1)}%`, `${a.delivery_ratio_pct.toFixed(1)}%`],
      ['P0 SOS PDR', `${f.p0_pdr_pct.toFixed(1)}%`, `${m.p0_pdr_pct.toFixed(1)}%`, `${a.p0_pdr_pct.toFixed(1)}%`],
      ['Dead-Zone Recovery', `${f.dead_zone_recovery_pct.toFixed(1)}%`, `${m.dead_zone_recovery_pct.toFixed(1)}%`, `${a.dead_zone_recovery_pct.toFixed(1)}%`],
      ['New Client Catch-Up', fmtCu(f.new_client_catchup_ms), fmtCu(m.new_client_catchup_ms), fmtCu(a.new_client_catchup_ms)],
      ['P95 Latency', `${f.p95_latency_ms} ms`, `${m.p95_latency_ms} ms`, `${a.p95_latency_ms} ms`],
      ['Leaf Battery (nRF52840)', `${f.leaf_mah_per_day.toFixed(1)} mAh/d`, `${m.leaf_mah_per_day.toFixed(1)} mAh/d`, `${a.leaf_mah_per_day.toFixed(2)} mAh/d`],
      ['RF Collisions', f.collisions.toLocaleString(), m.collisions.toLocaleString(), a.collisions.toLocaleString()],
      ['Legal TX Violations', f.legal_tx_violations, m.legal_tx_violations, a.legal_tx_violations],
      ['Spam / DoS Rejected', f.spam_rejected, m.spam_rejected, a.spam_rejected],
    ];
    document.getElementById('metrics-tbody').innerHTML = rows
      .map(
        ([k, v0, v1, v2]) =>
          `<tr><td>${k}</td><td>${v0}</td><td>${v1}</td><td class="hl">${v2}</td></tr>`
      )
      .join('');
  }

  function renderFrame() {
    if (!terrain || !terrainBitmap) return;
    ctx.clearRect(0, 0, terrainCanvas.width, terrainCanvas.height);
    ctx.drawImage(terrainBitmap, 0, 0, terrainCanvas.width, terrainCanvas.height);

    const run = simResult ? simResult.runs[activeProtoIdx] : null;
    const tickIdx = run ? Math.min(Math.floor(tickFloat), run.ticks.length - 1) : 0;
    const tick = run ? run.ticks[tickIdx] : null;

    // Build live position override map for mobile nodes
    const posMap = new Map();
    for (const nd of nodes) {
      posMap.set(nd.id, [nd.x_m, nd.y_m]);
    }
    if (tick) {
      for (const [id, xm, ym] of tick.mobile_positions) {
        posMap.set(id, [xm, ym]);
      }
    }

    // Draw real Austin roadways (Loop 360, MoPac, RM 2222, US-183)
    for (const rw of roadways) {
      if (!rw.points_m || rw.points_m.length < 2) continue;
      ctx.beginPath();
      rw.points_m.forEach(([xm, ym], i) => {
        const [px, py] = toPx(xm, ym);
        if (i === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      });
      ctx.strokeStyle = 'rgba(251, 191, 36, 0.28)';
      ctx.lineWidth = 2.2;
      ctx.stroke();

      const mid = rw.points_m[Math.floor(rw.points_m.length / 2)];
      const [lx, ly] = toPx(mid[0], mid[1]);
      ctx.fillStyle = 'rgba(251, 191, 36, 0.72)';
      ctx.font = '10px sans-serif';
      ctx.fillText(rw.name, lx + 5, ly - 4);
    }

    // Draw repeater coverage rings
    for (const nd of nodes) {
      if (nd.role === 'repeater_hilltop') {
        const [px, py] = toPx(nd.x_m, nd.y_m);
        const rPx = (2100 / terrain.width_m) * terrainCanvas.width;
        ctx.beginPath();
        ctx.arc(px, py, rPx, 0, Math.PI * 2);
        ctx.strokeStyle = 'rgba(56, 189, 248, 0.20)';
        ctx.lineWidth = 1.2;
        ctx.stroke();
      }
    }

    // Draw active RF transmission rings & arrows
    if (tick) {
      for (const tx of tick.active_txs) {
        const srcPos = posMap.get(tx.src);
        if (!srcPos) continue;
        const [sx, sy] = toPx(srcPos[0], srcPos[1]);
        const rPx = (tx.radius_m / terrain.width_m) * terrainCanvas.width * 0.55;
        let color = 'rgba(56, 189, 248, 0.65)';
        if (tx.collided) color = 'rgba(248, 113, 113, 0.85)';
        else if (tx.kind === 'beacon') color = 'rgba(52, 211, 153, 0.55)';
        else if (tx.kind === 'p0') color = 'rgba(248, 113, 113, 0.9)';
        else if (tx.kind === 'ferry') color = 'rgba(167, 139, 250, 0.85)';
        else if (tx.kind === 'flood') color = 'rgba(251, 191, 36, 0.45)';

        ctx.beginPath();
        ctx.arc(sx, sy, rPx, 0, Math.PI * 2);
        ctx.strokeStyle = color;
        ctx.lineWidth = tx.collided ? 2.5 : 1.5;
        ctx.stroke();

        if (tx.dst != null && posMap.has(tx.dst)) {
          const [dx, dy] = toPx(...posMap.get(tx.dst));
          ctx.beginPath();
          ctx.moveTo(sx, sy);
          ctx.lineTo(dx, dy);
          ctx.strokeStyle = color;
          ctx.lineWidth = 1.6;
          ctx.stroke();
        }
      }
    }

    // Draw User Freshness / Stale / Unreconstructed Heatmap overlay if a user is selected
    if (run && heatmapUserIdx !== null && run.node_freshness_s && run.node_freshness_s[heatmapUserIdx]) {
      const row = run.node_freshness_s[heatmapUserIdx];
      let cFresh = 0, cAging = 0, cStale = 0, cMiss = 0;
      for (let v = 0; v < row.length; v++) {
        if (v === heatmapUserIdx) continue;
        const lag = row[v];
        if (lag === -2) continue; // peer never originated data
        const p = posMap.get(v);
        if (!p) continue;
        const [px, py] = toPx(p[0], p[1]);
        let col = 'rgba(239, 68, 68, 0.50)'; // unreconstructed (-1)
        if (lag === -1) {
          cMiss++;
        } else if (lag <= 15) {
          col = 'rgba(34, 197, 94, 0.48)';
          cFresh++;
        } else if (lag <= 60) {
          col = 'rgba(234, 179, 8, 0.50)';
          cAging++;
        } else {
          col = 'rgba(249, 115, 22, 0.52)';
          cStale++;
        }
        const grad = ctx.createRadialGradient(px, py, 2, px, py, 16);
        grad.addColorStop(0, col);
        grad.addColorStop(1, 'rgba(0,0,0,0)');
        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.arc(px, py, 16, 0, Math.PI * 2);
        ctx.fill();
      }
      // Highlight selected observer node
      const uPos = posMap.get(heatmapUserIdx);
      if (uPos) {
        const [ux, uy] = toPx(uPos[0], uPos[1]);
        ctx.beginPath();
        ctx.arc(ux, uy, 11, 0, Math.PI * 2);
        ctx.strokeStyle = '#ffffff';
        ctx.lineWidth = 2.4;
        ctx.stroke();
      }
      const uNode = nodes.find((n) => n.id === heatmapUserIdx);
      const pct = run.node_reconstructed_pct ? run.node_reconstructed_pct[heatmapUserIdx] : 0;
      const totPeers = Math.max(1, cFresh + cAging + cStale + cMiss);
      document.getElementById('heatmap-stats').innerHTML =
        `<b>${uNode ? uNode.label : 'Node ' + heatmapUserIdx}</b> (${uNode ? uNode.role.replace('_', ' ') : ''}) — ` +
        `<b>${pct}%</b> of mesh events reconstructed under <b>${run.summary.label}</b><br/>` +
        `<span style="color:#22c55e">Fresh: <b>${cFresh}</b></span> · ` +
        `<span style="color:#eab308">Aging: <b>${cAging}</b></span> · ` +
        `<span style="color:#f97316">Stale: <b>${cStale}</b></span> · ` +
        `<span style="color:#ef4444">Unreconstructed: <b>${cMiss}</b> (${Math.round((cMiss / totPeers) * 100)}%)</span>`;
    }

    // Draw selected link inspection line
    if (selectedNodes.length === 2) {
      const a = posMap.get(selectedNodes[0]);
      const b = posMap.get(selectedNodes[1]);
      if (a && b) {
        const [ax, ay] = toPx(a[0], a[1]);
        const [bx, by] = toPx(b[0], b[1]);
        ctx.beginPath();
        ctx.setLineDash([6, 4]);
        ctx.moveTo(ax, ay);
        ctx.lineTo(bx, by);
        ctx.strokeStyle = '#ffffff';
        ctx.lineWidth = 2;
        ctx.stroke();
        ctx.setLineDash([]);
      }
    }

    // Draw nodes
    for (const nd of nodes) {
      const [xm, ym] = posMap.get(nd.id) || [nd.x_m, nd.y_m];
      const [px, py] = toPx(xm, ym);
      ctx.beginPath();
      if (nd.role === 'repeater_hilltop') {
        ctx.arc(px, py, 6.5, 0, Math.PI * 2);
        ctx.fillStyle = movingRepeaterIdx === nd.id ? '#fbbf24' : '#38bdf8';
        ctx.fill();
        ctx.strokeStyle = '#071320';
        ctx.lineWidth = 2;
        ctx.stroke();
        ctx.fillStyle = '#e6edf3';
        ctx.font = 'bold 10px sans-serif';
        ctx.fillText(nd.label, px + 8, py + 3);
      } else if (nd.role === 'mobile_vehicle') {
        ctx.arc(px, py, 4.8, 0, Math.PI * 2);
        ctx.fillStyle = '#fbbf24';
        ctx.fill();
        ctx.strokeStyle = '#0b1017';
        ctx.lineWidth = 1.5;
        ctx.stroke();
        ctx.fillStyle = '#fde68a';
        ctx.font = '9.5px sans-serif';
        ctx.fillText(nd.label, px + 6, py + 3);
      } else if (nd.role === 'rooftop_node') {
        ctx.save();
        ctx.translate(px, py);
        ctx.rotate(Math.PI / 4);
        ctx.fillStyle = '#2dd4bf';
        ctx.fillRect(-3, -3, 6, 6);
        ctx.restore();
      } else if (nd.role === 'new_client') {
        ctx.arc(px, py, 5, 0, Math.PI * 2);
        ctx.fillStyle = '#34d399';
        ctx.fill();
      } else if (nd.role === 'spammer') {
        ctx.arc(px, py, 5.5, 0, Math.PI * 2);
        ctx.fillStyle = '#f87171';
        ctx.fill();
      } else if (nd.role === 'handheld_outdoor') {
        ctx.arc(px, py, 2.6, 0, Math.PI * 2);
        ctx.fillStyle = 'rgba(226, 232, 240, 0.85)';
        ctx.fill();
      } else {
        // indoor_node
        ctx.fillStyle = 'rgba(148, 163, 184, 0.65)';
        ctx.fillRect(px - 2.2, py - 2.2, 4.4, 4.4);
      }
    }

    // Update live telemetry KPIs
    if (tick && run) {
      scrubber.max = run.ticks.length - 1;
      scrubber.value = tickIdx;
      timeLabel.textContent = `t = ${tick.time_s}s / ${simResult.duration_s}s`;
      document.getElementById('active-proto-name').textContent = run.summary.label;
      document.getElementById('kpi-util').textContent = `${tick.util_pct.toFixed(1)}%`;
      document.getElementById('kpi-pdr').textContent = `${tick.delivery_ratio_pct.toFixed(1)}%`;
      document.getElementById('kpi-col').textContent = tick.collisions_total.toLocaleString();
      document.getElementById('kpi-nc').textContent = `${tick.new_client_convergence_pct.toFixed(0)}%`;

      const tot = Math.max(1, tick.airtime_p0_ms + tick.airtime_p1_ms + tick.airtime_p2_ms + tick.airtime_ctrl_ms);
      document.getElementById('bar-p0').style.width = `${(tick.airtime_p0_ms / tot) * 100}%`;
      document.getElementById('bar-p1').style.width = `${(tick.airtime_p1_ms / tot) * 100}%`;
      document.getElementById('bar-p2').style.width = `${(tick.airtime_p2_ms / tot) * 100}%`;
      document.getElementById('bar-ctrl').style.width = `${(tick.airtime_ctrl_ms / tot) * 100}%`;
    }
  }

  function renderFresnelChart(lp, labelA, labelB) {
    const W = fresnelCanvas.width;
    const H = fresnelCanvas.height;
    fctx.clearRect(0, 0, W, H);
    const pad = { l: 36, r: 12, t: 14, b: 22 };
    const samples = lp.samples;
    let minY = Infinity, maxY = -Infinity;
    for (const s of samples) {
      minY = Math.min(minY, s.terrain_m, s.fresnel_60_lo_m);
      maxY = Math.max(maxY, s.terrain_m, s.fresnel_60_hi_m, s.los_m);
    }
    const ySpan = Math.max(10, maxY - minY);
    const xMap = (d) => pad.l + (d / lp.distance_m) * (W - pad.l - pad.r);
    const yMap = (e) => H - pad.b - ((e - minY) / ySpan) * (H - pad.t - pad.b);

    // 60% Fresnel zone band
    fctx.beginPath();
    samples.forEach((s, i) => {
      const x = xMap(s.dist_m), y = yMap(s.fresnel_60_hi_m);
      if (i === 0) fctx.moveTo(x, y); else fctx.lineTo(x, y);
    });
    for (let i = samples.length - 1; i >= 0; i--) {
      fctx.lineTo(xMap(samples[i].dist_m), yMap(samples[i].fresnel_60_lo_m));
    }
    fctx.closePath();
    fctx.fillStyle = lp.min_fresnel_clearance_ratio >= 0.6
      ? 'rgba(52, 211, 153, 0.20)'
      : 'rgba(248, 113, 113, 0.22)';
    fctx.fill();

    // Terrain fill
    fctx.beginPath();
    fctx.moveTo(xMap(0), H - pad.b);
    for (const s of samples) fctx.lineTo(xMap(s.dist_m), yMap(s.terrain_m));
    fctx.lineTo(xMap(lp.distance_m), H - pad.b);
    fctx.closePath();
    fctx.fillStyle = '#334155';
    fctx.fill();
    fctx.strokeStyle = '#94a3b8';
    fctx.lineWidth = 1.4;
    fctx.stroke();

    // LOS line
    fctx.beginPath();
    fctx.moveTo(xMap(0), yMap(samples[0].los_m));
    fctx.lineTo(xMap(lp.distance_m), yMap(samples[samples.length - 1].los_m));
    fctx.strokeStyle = '#38bdf8';
    fctx.lineWidth = 1.5;
    fctx.stroke();

    fctx.fillStyle = '#8b9bb4';
    fctx.font = '10px sans-serif';
    fctx.fillText(`${Math.round(maxY)}m`, 4, pad.t + 6);
    fctx.fillText(`${Math.round(minY)}m`, 4, H - pad.b);
    fctx.fillText(`0 km`, pad.l, H - 6);
    fctx.fillText(`${(lp.distance_m / 1000).toFixed(2)} km`, W - 52, H - 6);

    document.getElementById('fresnel-stats').innerHTML =
      `<b>${labelA} ↔ ${labelB}</b> (${(lp.distance_m / 1000).toFixed(2)} km @ ${lp.freq_mhz.toFixed(2)} MHz)<br/>` +
      `FSPL: <b>${lp.fspl_db.toFixed(1)} dB</b> · Knife-Edge Diff: <b>${lp.diffraction_db.toFixed(1)} dB</b> · Clutter: <b>${lp.foliage_clutter_db.toFixed(1)} dB</b><br/>` +
      `Min Fresnel Clearance: <b>${(lp.min_fresnel_clearance_ratio * 100).toFixed(0)}%</b> · ` +
      `A→B SNR: <b>${lp.snr_a_to_b_db.toFixed(1)} dB</b> · B→A SNR: <b>${lp.snr_b_to_a_db.toFixed(1)} dB</b>`;
  }

  async function inspectLink(idA, idB) {
    const a = nodes.find((n) => n.id === idA);
    const b = nodes.find((n) => n.id === idB);
    if (!a || !b) return;
    const resp = await fetch('/api/link_profile', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ax: a.x_m, ay: a.y_m, a_mast_m: a.mast_m,
        bx: b.x_m, by: b.y_m, b_mast_m: b.mast_m,
        region: document.getElementById('sel-region').value,
        phy: document.getElementById('sel-phy').value,
      }),
    });
    const lp = await resp.json();
    renderFresnelChart(lp, a.label, b.label);
  }

  async function runSimulation() {
    const btn = document.getElementById('btn-run');
    btn.textContent = 'Simulating...';
    btn.disabled = true;
    try {
      const resp = await fetch('/api/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          region: document.getElementById('sel-region').value,
          phy: document.getElementById('sel-phy').value,
          enable_fsk_local: document.getElementById('chk-fsk').checked,
          enable_adaptive_phy: document.getElementById('chk-adaptive-phy').checked,
          inject_new_client: document.getElementById('chk-newclient').checked,
          inject_spammer: document.getElementById('chk-spammer').checked,
          custom_repeaters: customRepeaters,
          duration_s: parseInt(document.getElementById('sel-duration').value, 10) || 600,
          seed: 42,
        }),
      });
      const data = await resp.json();
      nodes = data.nodes;
      simResult = data.result;
      tickFloat = 0;
      renderMetricsTable();
      // Auto-select an indoor or handheld user for the Freshness Heatmap + inspect first repeater link
      if (nodes.length > 15) {
        if (heatmapUserIdx === null) {
          const sampleUser = nodes.find((n) => n.role === 'indoor_node') || nodes[12];
          heatmapUserIdx = sampleUser.id;
        }
        if (selectedNodes.length < 2) {
          selectedNodes = [0, 12];
          inspectLink(0, 12);
        }
      }
    } finally {
      btn.textContent = 'Run 200-Node Sim';
      btn.disabled = false;
    }
  }

  terrainCanvas.addEventListener('click', (e) => {
    if (!terrain || !nodes.length) return;
    const rect = terrainCanvas.getBoundingClientRect();
    const px = ((e.clientX - rect.left) / rect.width) * terrainCanvas.width;
    const py = ((e.clientY - rect.top) / rect.height) * terrainCanvas.height;
    const [xm, ym] = toMeters(px, py);

    if (mode === 'move') {
      if (movingRepeaterIdx === null) {
        let best = null, bestD = 500;
        for (const nd of nodes) {
          if (nd.role !== 'repeater_hilltop') continue;
          const d = Math.hypot(nd.x_m - xm, nd.y_m - ym);
          if (d < bestD) { bestD = d; best = nd; }
        }
        if (best) {
          movingRepeaterIdx = best.id;
          mapHint.textContent = `Selected ${best.label}: click any hilltop to relocate it`;
        }
      } else {
        const rep = nodes.find((n) => n.id === movingRepeaterIdx);
        if (rep) {
          rep.x_m = xm;
          rep.y_m = ym;
          customRepeaters = nodes.filter((n) => n.role === 'repeater_hilltop').map((n) => [n.x_m, n.y_m]);
        }
        movingRepeaterIdx = null;
        mapHint.textContent = 'Repeater moved! Click "Run 200-Node Sim" to re-evaluate terrain links.';
      }
      return;
    }

    // Inspect or Heatmap nearest node
    let nearest = null, bestD = 450;
    for (const nd of nodes) {
      const d = Math.hypot(nd.x_m - xm, nd.y_m - ym);
      if (d < bestD) { bestD = d; nearest = nd; }
    }
    if (nearest) {
      if (mode === 'heatmap') {
        heatmapUserIdx = nearest.id;
        mapHint.textContent = `Heatmap perspective: ${nearest.label} (${nearest.role.replace('_', ' ')}) — switch protocol tabs to compare!`;
      } else {
        if (selectedNodes.length >= 2) selectedNodes = [];
        selectedNodes.push(nearest.id);
        if (selectedNodes.length === 2) {
          inspectLink(selectedNodes[0], selectedNodes[1]);
        }
      }
    }
  });

  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      activeProtoIdx = parseInt(btn.dataset.proto, 10);
    });
  });

  function setMode(nextMode, hintText) {
    mode = nextMode;
    movingRepeaterIdx = null;
    document.getElementById('btn-mode-heatmap').classList.toggle('active', nextMode === 'heatmap');
    document.getElementById('btn-mode-inspect').classList.toggle('active', nextMode === 'inspect');
    document.getElementById('btn-mode-move').classList.toggle('active', nextMode === 'move');
    mapHint.textContent = hintText;
  }

  document.getElementById('btn-mode-heatmap').addEventListener('click', () => {
    setMode('heatmap', 'Click any user node to see its Fresh / Stale / Unreconstructed data heatmap');
  });

  document.getElementById('btn-mode-inspect').addEventListener('click', () => {
    setMode('inspect', 'Click any 2 nodes to inspect elevation & Fresnel clearance');
  });

  document.getElementById('btn-mode-move').addEventListener('click', () => {
    setMode('move', 'Click a blue Repeater node, then click any new hilltop location');
  });

  document.getElementById('btn-run').addEventListener('click', runSimulation);
  btnPlay.addEventListener('click', () => {
    playing = !playing;
    btnPlay.textContent = playing ? 'Pause' : 'Play';
  });
  scrubber.addEventListener('input', () => {
    tickFloat = parseFloat(scrubber.value);
  });

  let lastTs = performance.now();
  function loop(ts) {
    const dt = (ts - lastTs) / 1000;
    lastTs = ts;
    if (playing && simResult) {
      const speed = parseFloat(selSpeed.value);
      const maxTick = simResult.runs[activeProtoIdx].ticks.length;
      tickFloat = (tickFloat + dt * speed) % Math.max(1, maxTick);
    }
    renderFrame();
    requestAnimationFrame(loop);
  }

  async function init() {
    const resp = await fetch('/api/scenario');
    const data = await resp.json();
    terrain = data.terrain;
    nodes = data.nodes;
    roadways = data.roadways || [];
    document.getElementById('terrain-badge').textContent =
      terrain.source === 'aws_terrarium_austin'
        ? 'AWS Terrarium DEM (Austin)'
        : 'Hill Country Procedural DEM';
    buildTerrainBitmap();
    await runSimulation();
    requestAnimationFrame(loop);
  }

  init();
})();
