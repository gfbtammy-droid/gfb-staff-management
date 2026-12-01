/* GFB Staff Performance - scoring rules (same maths as the Excel forms).
   Used by index.html and by the tests (node). */
(function (root) {
  const num = v => (v === '' || v === null || v === undefined || isNaN(+v)) ? null : +v;
  const r2 = v => Math.round((v + Number.EPSILON) * 100) / 100;

  /* ---------- Monthly scorecard ---------- */
  // Tier 1 KPI score 0-5: 3 at threshold, 5 at target, straight line, capped 0..5
  function kpiScore(k) {
    const a = num(k.actual), t = num(k.target), th = num(k.threshold);
    if (a === null || t === null || th === null) return null;
    const higher = (k.dir || 'Higher') === 'Higher';
    if (t === th) return (higher ? a >= t : a <= t) ? 5 : 0;
    const s = higher ? 3 + 2 * (a - th) / (t - th) : 3 + 2 * (th - a) / (th - t);
    return Math.max(0, Math.min(5, s));
  }
  function kpiFlag(k) {
    const a = num(k.actual), th = num(k.threshold);
    if (a === null || th === null) return '';
    return ((k.dir || 'Higher') === 'Higher' ? a < th : a > th) ? 'RED' : 'GREEN';
  }
  function gateFlag(g) { return !g.result ? '' : g.result === 'Fail' ? 'RED' : g.result === 'To Improve' ? 'AMBER' : 'GREEN'; }

  function scorecard(sc) {
    const kpis = (sc.kpis || []).map(k => {
      const s = kpiScore(k);
      return { score: s, contribution: s === null ? 0 : s / 5 * (num(k.weight) || 0), flag: kpiFlag(k) };
    });
    const teamProd = kpis.reduce((a, k) => a + k.contribution, 0);
    const critFails = (sc.gate || []).filter(g => g.critical && g.result === 'Fail').length;
    const floor = num(sc.floor) ?? 0;
    const gateFactor = critFails > 0 ? floor : 1;
    const std = num(sc.stdHours) || 0, cap = num(sc.cap) ?? 1.1, base = num(sc.base) || 0;
    const beh = sc.behaviour || [];
    const staff = (sc.staff || []).map(p => {
      const behaviour = beh.reduce((a, b, i) => a + (num(b.weight) || 0) * (num((p.scores || [])[i]) || 0), 0) / 5;
      const worked = num(p.worked) || 0, leave = num(p.leave) || 0, ot15 = num(p.ot15) || 0, ot20 = num(p.ot20) || 0;
      const credited = sc.creditRule === 'worked' ? worked : worked + leave + ot15 + ot20;
      const factor = credited === 0 || std === 0 ? 0 : Math.min(cap, Math.max(0, credited / std));
      const baseScore = teamProd + behaviour;
      const incentive = baseScore * factor * gateFactor * base;
      const missing = beh.some((b, i) => num((p.scores || [])[i]) === null);
      return { behaviour, credited, factor, baseScore, incentive, missing };
    });
    const kpiWeight = (sc.kpis || []).reduce((a, k) => a + (num(k.weight) || 0), 0);
    const behWeight = beh.reduce((a, b) => a + (num(b.weight) || 0), 0);
    return {
      kpis, teamProd, critFails, gateFactor, staff,
      total: staff.reduce((a, p) => a + p.incentive, 0),
      reds: kpis.filter(k => k.flag === 'RED').length + (sc.gate || []).filter(g => g.result === 'Fail').length,
      ambers: (sc.gate || []).filter(g => g.result === 'To Improve').length,
      kpiWeight, behWeight,
      actualsMissing: (sc.kpis || []).filter(k => num(k.actual) === null).length,
      gateMissing: (sc.gate || []).filter(g => !g.result).length
    };
  }

  /* ---------- Annual appraisal ---------- */
  // cfg.kras = [{name, weight, items:[4]}]; scores = flat array, 4 per KRA, each 1-4
  function appraisal(a, cfg) {
    const kras = cfg.kras || [];
    const sc = a.scores || [];
    let pos = 0, filled = true;
    const kraScores = kras.map(k => {
      const n = (k.items || []).length || 4;
      const vals = sc.slice(pos, pos + n).map(num); pos += n;
      if (vals.length < n || vals.some(v => v === null)) filled = false;
      const sum = vals.reduce((x, v) => x + (v || 0), 0);
      return r2(sum / (4 * n) * (num(k.weight) || 0) * 4);
    });
    const hod = filled ? r2(kraScores.reduce((x, v) => x + v, 0)) : null;
    const self = num(a.selfRating);
    const hw = num(cfg.hodWeight) ?? 0.8, sw = num(cfg.selfWeight) ?? 0.2;
    // not rounded, as Excel R38. Excel treats a blank self-rating as 0 (pulls the total down); the app waits for it instead
    const final = hod === null || self === null ? null : hod * hw + self * sw;
    const bands = (cfg.bands || []).slice().sort((x, y) => y.min - x.min);
    const band = final === null ? null : (bands.find(b => final >= b.min) || bands[bands.length - 1] || null);
    const weightSum = kras.reduce((x, k) => x + (num(k.weight) || 0), 0);
    return { kraScores, hod, self, final, selfMissing: self === null, band, filled, missing: sc.filter(v => num(v) === null).length, weightSum };
  }

  const api = { kpiScore, kpiFlag, gateFlag, scorecard, appraisal, r2, num };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.Calc = api;
})(this);
