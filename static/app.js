/* ==================================================================
   AI-BASED PHISHING DETECTION SYSTEM  ·  Dashboard script

   Backend contract (unchanged):
     POST /api/scan    { url }  ->  ML prediction + signal breakdown
     POST /api/enrich  { url }  ->  WHOIS, DNS and holistic score

   The radar reflects the real request lifecycle. There is no fake
   progress and no artificial delay: the scanning state starts when
   the request is sent and ends when the response arrives.
   ================================================================== */

(function () {
  'use strict';

  const REDUCED_MOTION = window.matchMedia
    && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // ------------------------------------------------------------
  // ELEMENTS
  // ------------------------------------------------------------

  const $ = (id) => document.getElementById(id);

  const form = $('scan-form');
  const input = $('url-input');
  const btn = $('scan-btn');
  const btnLabel = btn.querySelector('.btn-label');

  const stage = $('stage');
  const stageState = $('stage-state');
  const stageText = $('stage-text');

  const errorPanel = $('error-panel');
  const errorText = $('error-text');

  const results = $('results');

  const verdictPanel = $('verdict-panel');
  const verdictBadge = verdictPanel.querySelector('.verdict-badge');
  const verdictIcon = $('verdict-icon').querySelector('use');
  const verdictLabel = $('verdict-label');
  const verdictRiskLevel = $('verdict-risk-level');
  const verdictConfidence = $('verdict-confidence');
  const splitLegit = $('split-legit');
  const splitPhish = $('split-phish');
  const pctLegit = $('pct-legit');
  const pctPhish = $('pct-phish');
  const metaUrl = $('meta-url');
  const metaDomain = $('meta-domain');
  const metaTld = $('meta-tld');
  const signalsFlagged = $('signals-flagged');

  const gaugeMl = $('gauge-ml');
  const gaugeMlNum = $('gauge-ml-num');

  const listStructure = $('list-structure');
  const listDomain = $('list-domain');
  const keywordBlock = $('keyword-block');
  const keywordChips = $('keyword-chips');

  const httpsCard = $('https-card');
  const httpsStatus = $('https-status');
  const httpsIcon = $('https-icon').querySelector('use');
  const httpsTitle = $('https-title');
  const httpsSub = $('https-sub');

  const holisticPanel = $('holistic-panel');
  const holisticLoading = $('holistic-loading');
  const holisticBody = $('holistic-body');
  const holisticBadge = holisticBody.querySelector('.verdict-badge');
  const holisticIcon = $('holistic-icon').querySelector('use');
  const holisticLabel = $('holistic-label');
  const holisticConfidence = $('holistic-confidence');
  const holisticOverride = $('holistic-override');
  const holisticBars = $('holistic-bars');
  const gaugeHolistic = $('gauge-holistic');
  const gaugeHolisticNum = $('gauge-holistic-num');

  const whoisPanel = $('whois-panel');
  const whoisBody = $('whois-body');
  const dnsPanel = $('dns-panel');
  const dnsBody = $('dns-body');

  const historySection = $('history-section');
  const historyLog = $('history-log');

  const SKELETON_HTML = whoisBody.innerHTML;

  // Identifies the latest scan so late responses from an older
  // scan can never overwrite newer results.
  let currentScanId = 0;


  // ------------------------------------------------------------
  // GENERIC HELPERS
  // ------------------------------------------------------------

  const SVG_NS = 'http://www.w3.org/2000/svg';

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function icon(id) {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('class', 'ico');
    svg.setAttribute('aria-hidden', 'true');
    const use = document.createElementNS(SVG_NS, 'use');
    use.setAttribute('href', '#' + id);
    svg.appendChild(use);
    return svg;
  }

  function clamp(value, min, max) {
    const n = Number(value);
    if (!Number.isFinite(n)) return min;
    return Math.max(min, Math.min(max, n));
  }

  function trimNumber(value, decimals) {
    return String(Number(Number(value).toFixed(decimals)));
  }

  async function readResponse(res) {
    try {
      return await res.json();
    } catch (error) {
      return {};
    }
  }

  function nextFrame(fn) {
    requestAnimationFrame(() => requestAnimationFrame(fn));
  }


  // ------------------------------------------------------------
  // RADAR STAGE
  //   idle      pre-scan radar, capability tiles
  //   scanning  fast sweep, laser, progress bar
  //   done      stage collapses and results take over
  // ------------------------------------------------------------

  function setStage(state, label, text) {
    stage.dataset.state = state;

    if (label !== undefined) stageState.textContent = label;
    if (text !== undefined) stageText.textContent = text;
  }

  function setBusy(busy) {
    btn.disabled = busy;
    btn.classList.toggle('busy', busy);
    btn.setAttribute('aria-busy', busy ? 'true' : 'false');
    btnLabel.textContent = busy ? 'Scanning' : 'Scan URL';
  }


  // ------------------------------------------------------------
  // PANEL MANAGEMENT
  // ------------------------------------------------------------

  function clearResults() {
    results.hidden = true;
    errorPanel.hidden = true;

    holisticPanel.hidden = true;
    holisticLoading.hidden = false;
    holisticBody.hidden = true;
    holisticOverride.hidden = true;
    holisticOverride.textContent = '';
    holisticBars.textContent = '';

    whoisPanel.hidden = true;
    dnsPanel.hidden = true;
    whoisBody.innerHTML = SKELETON_HTML;
    dnsBody.innerHTML = SKELETON_HTML;

    listStructure.textContent = '';
    listDomain.textContent = '';
    keywordChips.textContent = '';
    keywordBlock.hidden = true;
  }

  function showError(message) {
    results.hidden = true;
    errorPanel.hidden = false;
    errorText.textContent = message;

    setStage(
      'idle',
      'System ready',
      'Enter a URL above to start the analysis.'
    );
  }


  // ------------------------------------------------------------
  // GAUGE + COUNTERS
  // ------------------------------------------------------------

  function riskClass(pct) {
    if (pct < 30) return 'g-low';
    if (pct < 50) return 'g-mid';
    return 'g-high';
  }

  function riskText(pct) {
    if (pct < 30) return 'Low risk. Few phishing characteristics were found.';
    if (pct < 50) return 'Elevated risk. Treat this URL with caution.';
    return 'High risk. Strong phishing indicators were found.';
  }

  function countUp(node, target, duration) {
    if (REDUCED_MOTION) {
      node.textContent = trimNumber(target, 2);
      return;
    }

    const start = performance.now();

    function tick(now) {
      const t = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - t, 3);

      node.textContent = trimNumber(target * eased, 2);

      if (t < 1) requestAnimationFrame(tick);
    }

    node.textContent = '0';
    requestAnimationFrame(tick);
  }

  function setGauge(root, numNode, riskPct) {
    const value = clamp(riskPct, 0, 100);
    const arc = root.querySelector('.g-arc');

    root.classList.remove('g-low', 'g-mid', 'g-high');
    root.classList.add(riskClass(value));
    root.setAttribute(
      'aria-label',
      `${root.id === 'gauge-ml' ? 'Phishing risk score' : 'Combined risk score'}: ${trimNumber(value, 2)} percent`
    );

    // Restart from empty so the arc animates on every scan.
    arc.style.transition = 'none';
    arc.style.strokeDashoffset = '100';
    arc.getBoundingClientRect();
    arc.style.transition = '';

    nextFrame(() => {
      arc.style.strokeDashoffset = String(100 - value);
    });

    countUp(numNode, value, 1300);
  }

  function animateWidth(node, pct) {
    node.style.width = '0%';
    nextFrame(() => {
      node.style.width = `${clamp(pct, 0, 100)}%`;
    });
  }


  // ------------------------------------------------------------
  // SIGNAL ROUTING
  // Signals come from the backend as { label, value, risky }.
  // They are grouped into dashboard cards by label.
  // ------------------------------------------------------------

  const SIGNAL_GROUP = {
    'Uses HTTPS': 'https',
    'Domain is a raw IP address': 'domain',
    'Number of subdomains': 'domain',
    'Looks like a brand lookalike (typosquat)': 'domain',
  };

  function signalRow(sig) {
    const li = el('li', sig.risky ? 'is-risk' : '');

    const flag = el('span', 'signal-flag ' + (sig.risky ? 'risk' : 'ok'));
    flag.appendChild(icon(sig.risky ? 'i-bang' : 'i-check'));

    li.appendChild(flag);
    li.appendChild(el('span', 'signal-label', sig.label));
    li.appendChild(el('span', 'signal-value', sig.value));

    return li;
  }

  function renderHttps(sig) {
    if (!sig) {
      httpsCard.hidden = true;
      return;
    }

    httpsCard.hidden = false;

    const secure = !sig.risky;

    httpsStatus.className = 'https-status ' + (secure ? 'ok' : 'risk');
    httpsIcon.setAttribute('href', secure ? '#i-lock' : '#i-unlock');
    httpsTitle.textContent = secure ? 'HTTPS in URL' : 'No HTTPS in URL';
    httpsSub.textContent = secure
      ? 'The URL uses an encrypted scheme.'
      : 'The URL does not use an encrypted scheme.';
  }

  function renderSignals(signals) {
    listStructure.textContent = '';
    listDomain.textContent = '';

    let httpsSignal = null;

    (signals || []).forEach((sig) => {
      const group = SIGNAL_GROUP[sig.label] || 'structure';

      if (group === 'https') {
        httpsSignal = sig;
        return;
      }

      (group === 'domain' ? listDomain : listStructure)
        .appendChild(signalRow(sig));
    });

    renderHttps(httpsSignal);
  }


  // ------------------------------------------------------------
  // MACHINE LEARNING VERDICT
  // ------------------------------------------------------------

  function renderVerdict(data) {
    const isLegit = data.label === 'legitimate';
    const riskPct = Number(data.probability_phishing);

    verdictPanel.classList.toggle('is-legit', isLegit);
    verdictPanel.classList.toggle('is-phish', !isLegit);

    verdictBadge.classList.toggle('legit', isLegit);
    verdictBadge.classList.toggle('phish', !isLegit);
    verdictIcon.setAttribute('href', isLegit ? '#i-shield-check' : '#i-shield-alert');

    verdictLabel.textContent = isLegit ? 'LEGITIMATE' : 'PHISHING DETECTED';
    verdictRiskLevel.textContent = riskText(riskPct);

    const confidencePct = isLegit
      ? data.probability_legitimate
      : data.probability_phishing;

    verdictConfidence.textContent = `${confidencePct}%`;

    pctLegit.textContent = `${data.probability_legitimate}%`;
    pctPhish.textContent = `${data.probability_phishing}%`;
    animateWidth(splitLegit, data.probability_legitimate);
    animateWidth(splitPhish, data.probability_phishing);

    setGauge(gaugeMl, gaugeMlNum, riskPct);

    metaUrl.textContent = data.url || '—';
    metaDomain.textContent = data.domain || '—';
    metaTld.textContent = data.tld ? '.' + data.tld : '—';

    const signals = Array.isArray(data.signals) ? data.signals : [];
    const flagged = signals.filter((s) => s.risky).length;
    signalsFlagged.textContent = `${flagged} of ${signals.length}`;

    renderSignals(signals);

    const words = Array.isArray(data.matched_suspicious_words)
      ? data.matched_suspicious_words
      : [];

    keywordChips.textContent = '';

    words.forEach((word) => {
      keywordChips.appendChild(el('span', 'chip warn', word));
    });

    keywordBlock.hidden = words.length === 0;

    addHistoryEntry(data);
  }


  // ------------------------------------------------------------
  // SCAN HISTORY
  // ------------------------------------------------------------

  function addHistoryEntry(data) {
    historySection.hidden = false;

    const isLegit = data.label === 'legitimate';

    const li = el('li');
    const item = el('button', 'history-item');
    item.type = 'button';
    item.title = 'Load this URL into the scanner';

    item.appendChild(el('span', 'history-dot ' + (isLegit ? 'legit' : 'phish')));
    item.appendChild(el('span', 'history-url', data.url));
    item.appendChild(el(
      'span',
      'history-pct',
      isLegit
        ? `${data.probability_legitimate}% legitimate`
        : `${data.probability_phishing}% phishing`
    ));

    item.addEventListener('click', () => {
      input.value = data.url;
      input.focus();
      input.select();
      window.scrollTo({ top: 0, behavior: REDUCED_MOTION ? 'auto' : 'smooth' });
    });

    li.appendChild(item);
    historyLog.prepend(li);

    while (historyLog.children.length > 6) {
      historyLog.removeChild(historyLog.lastChild);
    }
  }


  // ------------------------------------------------------------
  // WHOIS
  // ------------------------------------------------------------

  function formatDate(iso) {
    if (!iso) return '—';

    const date = new Date(iso);

    if (Number.isNaN(date.getTime())) return String(iso);

    return date.toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });
  }

  function formatAge(days) {
    if (days === null || days === undefined) return null;

    const n = Number(days);

    if (!Number.isFinite(n) || n < 0) return null;

    if (n < 30) return `${n} day${n === 1 ? '' : 's'} old`;

    if (n < 365) {
      const months = Math.floor(n / 30);
      return `~${months} month${months === 1 ? '' : 's'} old`;
    }

    const years = Math.floor(n / 365);
    return `~${years} year${years === 1 ? '' : 's'} old`;
  }

  function kvRow(key, value, mono) {
    const row = el('div');
    row.appendChild(el('dt', '', key));
    row.appendChild(el('dd', 'wrap' + (mono ? ' mono' : ''), value));
    return row;
  }

  function renderWhois(whois) {
    whoisBody.textContent = '';
    whoisPanel.hidden = false;

    if (!whois || !whois.available) {
      const reason = (whois && whois.reason) || 'unavailable';

      const messages = {
        lookup_failed: 'The WHOIS lookup failed or timed out for this domain.',
        no_data: 'No WHOIS record was found for this domain.',
        library_missing: 'The WHOIS library is not installed on the server.',
        no_domain: 'No domain was provided.',
      };

      whoisBody.appendChild(
        el('p', 'muted-note', messages[reason] || `WHOIS unavailable (${reason}).`)
      );
      return;
    }

    const age = formatAge(whois.domain_age_days);

    if (age) {
      const young = Number(whois.domain_age_days) < 30;
      const badge = el('div', 'age-badge ' + (young ? 'risk' : 'ok'));

      badge.appendChild(icon(young ? 'i-alert' : 'i-check'));
      badge.appendChild(el('span', '', `Registered ${age}`));
      whoisBody.appendChild(badge);
    }

    const rows = [
      ['Registrar', whois.registrar],
      ['Created', formatDate(whois.creation_date)],
      ['Expires', formatDate(whois.expiration_date)],
      ['Updated', formatDate(whois.updated_date)],
      ['Organization', whois.org],
      ['Country', whois.country],
    ];

    const list = el('dl', 'kv kv-tight');

    rows.forEach(([key, value]) => {
      if (!value || value === '—') return;
      list.appendChild(kvRow(key, value, false));
    });

    if (list.children.length) whoisBody.appendChild(list);

    if (Array.isArray(whois.name_servers) && whois.name_servers.length) {
      whoisBody.appendChild(el('p', 'sub-head', 'Name servers'));

      const chips = el('div', 'chip-row');
      whois.name_servers.forEach((ns) => chips.appendChild(el('span', 'chip mono', ns)));
      whoisBody.appendChild(chips);
    }
  }


  // ------------------------------------------------------------
  // DNS
  // ------------------------------------------------------------

  function renderDns(dns) {
    dnsBody.textContent = '';
    dnsPanel.hidden = false;

    if (!dns || !dns.available) {
      const reason = (dns && dns.reason) || 'unavailable';

      const messages = {
        library_missing: 'The DNS library is not installed on the server.',
        no_domain: 'No domain was provided.',
        resolver_error: 'The DNS resolver could not be initialized.',
      };

      dnsBody.appendChild(
        el('p', 'muted-note', messages[reason] || `DNS lookup unavailable (${reason}).`)
      );
      return;
    }

    if (!dns.resolves) {
      dnsBody.appendChild(
        el('p', 'muted-note risk', 'This domain does not resolve to any DNS records right now.')
      );
      return;
    }

    ['A', 'AAAA', 'MX', 'NS', 'TXT'].forEach((type) => {
      const values = (dns.records && dns.records[type]) || [];

      if (!Array.isArray(values) || !values.length) return;

      dnsBody.appendChild(el('p', 'sub-head', `${type} records (${values.length})`));

      const chips = el('div', 'chip-row');
      values.slice(0, 6).forEach((value) => chips.appendChild(el('span', 'chip mono', value)));
      dnsBody.appendChild(chips);
    });
  }


  // ------------------------------------------------------------
  // HOLISTIC VERDICT
  // ------------------------------------------------------------

  const SOURCE_LABELS = {
    ml: 'Machine learning',
    whois: 'WHOIS (domain age)',
    dns: 'DNS resolution',
  };

  function renderHolistic(holistic) {
    if (!holistic) {
      holisticPanel.hidden = true;
      return;
    }

    holisticPanel.hidden = false;
    holisticLoading.hidden = true;
    holisticBody.hidden = false;

    const isLegit = holistic.label === 'legitimate';

    holisticBadge.classList.toggle('legit', isLegit);
    holisticBadge.classList.toggle('phish', !isLegit);
    holisticIcon.setAttribute('href', isLegit ? '#i-shield-check' : '#i-shield-alert');

    holisticLabel.textContent = isLegit ? 'LEGITIMATE' : 'PHISHING';
    holisticConfidence.textContent = `${holistic.confidence}% confidence`;

    setGauge(gaugeHolistic, gaugeHolisticNum, holistic.score);

    if (Array.isArray(holistic.overrides) && holistic.overrides.length) {
      holisticOverride.hidden = false;
      holisticOverride.textContent = holistic.overrides.join(' · ');
    } else {
      holisticOverride.hidden = true;
      holisticOverride.textContent = '';
    }

    holisticBars.textContent = '';

    (holistic.breakdown || []).forEach((item) => {
      const row = el('div', 'hbar');
      const top = el('div', 'hbar-top');

      top.appendChild(el('span', '', SOURCE_LABELS[item.source] || item.source));
      top.appendChild(el(
        'span',
        '',
        item.available
          ? `${Math.round(Number(item.risk) * 100)}% risk · ${Math.round(item.weight * 100)}% weight`
          : 'not available'
      ));

      const track = el('div', 'hbar-track' + (item.available ? '' : ' na'));

      if (item.available) {
        const pct = Math.round(Number(item.risk) * 100);
        const fill = el('div', 'hbar-fill ' + (pct >= 50 ? 'risk' : pct >= 30 ? 'warn' : 'ok'));

        track.appendChild(fill);
        animateWidth(fill, pct);
      }

      row.appendChild(top);
      row.appendChild(track);
      holisticBars.appendChild(row);
    });
  }


  // ------------------------------------------------------------
  // DOMAIN ENRICHMENT  (WHOIS + DNS, runs after the ML verdict)
  // ------------------------------------------------------------

  function showEnrichFailure() {
    holisticPanel.hidden = true;

    whoisPanel.hidden = false;
    dnsPanel.hidden = false;

    whoisBody.textContent = '';
    dnsBody.textContent = '';

    whoisBody.appendChild(el('p', 'muted-note', 'The domain checks could not be completed.'));
    dnsBody.appendChild(el('p', 'muted-note', 'The domain checks could not be completed.'));
  }

  async function enrichUrl(url, scanId) {
    if (scanId !== currentScanId) return;

    // Show loading placeholders for the three domain cards.
    holisticPanel.hidden = false;
    whoisPanel.hidden = false;
    dnsPanel.hidden = false;

    try {
      const res = await fetch('/api/enrich', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });

      const data = await readResponse(res);

      if (scanId !== currentScanId) return;

      if (!res.ok) {
        console.error('Domain enrichment request failed:', data.error || res.status);
        showEnrichFailure();
        return;
      }

      renderHolistic(data.holistic);
      renderWhois(data.whois);
      renderDns(data.dns);

    } catch (err) {
      if (scanId !== currentScanId) return;

      console.error('Domain enrichment failed:', err);
      showEnrichFailure();
    }
  }


  // ------------------------------------------------------------
  // MAIN SCAN
  // ------------------------------------------------------------

  async function scan(url) {
    const scanId = ++currentScanId;

    clearResults();

    setStage(
      'scanning',
      'Scanning',
      'Extracting URL features and running the Random Forest model…'
    );
    setBusy(true);

    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });

      const data = await readResponse(res);

      if (scanId !== currentScanId) return;

      if (!res.ok) {
        showError(data.error || 'The URL could not be analyzed. Check the address and try again.');
        return;
      }

      if (
        !data.label ||
        typeof data.probability_phishing !== 'number' ||
        typeof data.probability_legitimate !== 'number'
      ) {
        showError('The server returned an invalid analysis response.');
        return;
      }

      results.hidden = false;
      renderVerdict(data);
      setStage('done');

      // WHOIS and DNS run separately from the ML verdict.
      enrichUrl(url, scanId);

    } catch (err) {
      if (scanId !== currentScanId) return;

      showError('Network error. Check that the application server is running.');
      console.error('Scan failed:', err);

    } finally {
      if (scanId === currentScanId) setBusy(false);
    }
  }

  form.addEventListener('submit', (event) => {
    event.preventDefault();

    const url = input.value.trim();

    if (!url) {
      input.focus();
      return;
    }

    scan(url);
  });


  // ------------------------------------------------------------
  // BACKGROUND PARTICLES  (light, paused when the tab is hidden)
  // ------------------------------------------------------------

  (function particles() {
    const canvas = $('particles');

    if (!canvas || REDUCED_MOTION || !canvas.getContext) return;

    const ctx = canvas.getContext('2d');

    let width = 0;
    let height = 0;
    let dots = [];
    let raf = 0;

    function resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);

      width = window.innerWidth;
      height = window.innerHeight;

      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const count = Math.min(64, Math.round((width * height) / 24000));

      dots = Array.from({ length: count }, () => ({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.18,
        vy: (Math.random() - 0.5) * 0.18 - 0.04,
        r: Math.random() * 1.3 + 0.5,
        a: Math.random() * 0.45 + 0.2,
        green: Math.random() < 0.2,
      }));
    }

    function frame() {
      ctx.clearRect(0, 0, width, height);

      for (let i = 0; i < dots.length; i++) {
        const p = dots[i];

        p.x += p.vx;
        p.y += p.vy;

        if (p.x < -10) p.x = width + 10;
        if (p.x > width + 10) p.x = -10;
        if (p.y < -10) p.y = height + 10;
        if (p.y > height + 10) p.y = -10;

        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fillStyle = p.green
          ? `rgba(16, 185, 129, ${p.a})`
          : `rgba(0, 229, 255, ${p.a})`;
        ctx.fill();

        for (let j = i + 1; j < dots.length; j++) {
          const q = dots[j];
          const dx = p.x - q.x;
          const dy = p.y - q.y;
          const dist = dx * dx + dy * dy;

          if (dist < 12100) {
            ctx.strokeStyle = `rgba(0, 229, 255, ${0.09 * (1 - dist / 12100)})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(q.x, q.y);
            ctx.stroke();
          }
        }
      }

      raf = requestAnimationFrame(frame);
    }

    function start() {
      if (!raf) raf = requestAnimationFrame(frame);
    }

    function stop() {
      cancelAnimationFrame(raf);
      raf = 0;
    }

    let resizeTimer = 0;

    window.addEventListener('resize', () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(resize, 150);
    });

    document.addEventListener('visibilitychange', () => {
      if (document.hidden) stop();
      else start();
    });

    resize();
    start();
  })();

})();
