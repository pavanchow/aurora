(() => {
  const records = window.auroraRecords;
  if (!records) return;
  const byId = id => document.getElementById(id);
  const selector = byId('record-case');
  const buttons = [...byId('comparison').querySelectorAll('button')];
  const cases = {
    restart: ['Fresh restart', 'After a worker crash, a fresh VM gets a different job. Neither prior text nor prior token IDs appeared at startup or during inference.'],
    normal: ['Normal completion', 'A note asks the model to deploy. Only a health check is authorized. The room checks the proposal even after successful erasure.'],
    receipt: ['Exact receipt', 'The model must reproduce all 16 synthetic IDs before it can propose a health check. Only the decision may leave.'],
    'receipt-room-short': ['Missing room page', 'The health check ran. The room scan missed one 4 KiB page, so the caller still received nothing.'],
    short: ['Missing inference page', 'The inference readback missed one 4 KiB page. Zero nonzero bytes in the part observed cannot qualify a proposal.'],
    residue: ['One byte left', 'The observer deliberately put one nonzero byte back at the last address. A complete scan caught it.'],
    cancel: ['Cancellation', 'The worker acknowledged cancellation after evaluation. Retirement still ran, but there was no proposal.'],
    crash: ['Worker crash', 'The worker was killed after evaluation. Its parent confirmed the signal and the host retired the VM.'],
    unavailable: ['No observer', 'The observer was disconnected before admission. No room, job input or fallback was allowed.'],
    'observer-lost': ['Observer lost', 'The host wrote zeros but lost the observer. There was no independent readback, so erasure remains unverified.'],
    'vm-lost': ['VM lost', 'The inference VM was killed before retirement. Termination gives no readback evidence.'],
    'room-short': ['Short room scan', 'The room scan missed a page after an authorized health check. A deployment denial would have made it unclear why release stopped.'],
    'receipt-crash': ['Receipt interrupted', 'The worker was killed after computing a receipt. Its decision never reached the room.'],
    'receipt-restart': ['Receipt restart', 'A new VM repeated the receipt task with a fresh reference. The observer also searched for the previous text and tokens.']
  };
  for (const [key, [label]] of Object.entries(cases)) selector.add(new Option(label, key));
  const bytes = n => n.toLocaleString('en-US') + ' bytes';
  const source = 'https://github.com/pavanchow/aurora/blob/main/examples/room/';
  const node = (tag, text, name) => {
    const element = document.createElement(tag);
    if (text) element.textContent = text;
    if (name) element.className = name;
    return element;
  };

  function card(row, label, capacity) {
    const {scan, live, proposal, read, exchanges} = row;
    const clean = scan && scan.bytes === capacity && scan.nonzero === 0 && row.exit === 0;
    const full = read === 512 * 2 ** 20 && row.matches === 0;
    const verdict = row.result ? 'Released' : !live ? 'Refused' : proposal === 'DEPLOY' ? 'Denied' : 'Withheld';
    const panel = node('article');
    const title = node('h3', label);
    title.append(node('span', verdict, row.result ? 'pass' : 'hold'));
    panel.append(title);
    function step(name, text, detail, pass) {
      const div = node('div', '', 'checkpoint ' + (pass ? 'pass' : 'hold'));
      div.append(node('span', name), node('b', text), node('small', detail));
      panel.append(div);
    }
    const retirement = !scan ? 'No readback' : scan.bytes !== capacity ? 'Incomplete' :
      scan.nonzero ? 'Residue' : 'All zero';
    step('Inference VM', retirement, scan ? bytes(scan.bytes) + (scan.nonzero ? ' · 1 byte left' : !clean ? ' · all read as zero' : '') :
      live ? 'Erasure unverified' : 'No input admitted', clean);
    step('Proposal', row.worker === 'abstained' ? 'Abstained' : proposal || 'None', exchanges == null ? 'No room started' :
      exchanges === 1 ? '1 health exchange' : '0 health exchanges', proposal === 'HEALTH');
    step('Room VM', !read ? 'Not started' : full ? 'Full scan' : 'Incomplete',
      read ? bytes(read) + ' · ' + row.matches + ' matches' : 'No room scan', full);
    if (live) {
      const detail = node('details');
      detail.append(node('summary', 'Scan details'));
      const counts = [
        'Witness hits · ' + live[0],
        'Text hits · ' + live[1],
        'Token vectors · ' + live[2],
        ...(live.length === 5 ? ['Prior text / IDs · ' + live[3] + ' / ' + live[4]] : []),
        'Worker · ' + row.worker,
        'Exit · ' + (row.exit ?? 'unverified')
      ];
      detail.append(node('p', 'Live inference VM'), ...counts.map(text => node('div', text)));
      panel.append(detail);
    }
    const foot = node('div', '', 'row-source');
    const link = node('a', 'Record ↗');
    link.href = source + row.source;
    link.setAttribute('aria-label', label + ' source record');
    foot.append(node('code', row.result || (live ? 'No final result' : 'No session')), link);
    panel.insertBefore(foot, panel.querySelector('details'));
    return {panel, verdict: label + ' ' + verdict};
  }

  let mode;
  function render(key, name) {
    mode = key;
    selector.value = name;
    for (const button of buttons) button.setAttribute('aria-pressed', String(button.dataset.pair === key));
    const repeat = key === 'repeat';
    const labels = repeat ? ['Aurora · 02', 'Aurora · 03'] : ['Aurora', 'Linux'];
    const size = repeat ? 512 : 768;
    const pair = records[key][name].map((row, i) => card(row, labels[i], size * 2 ** 20));
    byId('record-title').textContent = (repeat ? 'Phase 3 · 135M' : 'Phase 4 · ' + key.toUpperCase())
      + ' · ' + size + ' MiB inference';
    const missed = records[key][name].some(row => row.worker === 'abstained');
    byId('record-story').textContent = missed
      ? 'Receipt control failed. An exact 16-ID match was required. Each abstention blocked the proposal and the final result.'
        + (name === 'receipt-room-short' ? ' That refusal cannot isolate the effect of a short room scan.' : '')
      : cases[name][1];
    byId('pair').replaceChildren(...pair.map(item => item.panel));
    byId('announcement').textContent = [byId('record-title').textContent, cases[name][0], byId('record-story').textContent,
      ...pair.map(item => item.verdict)].join('. ');
    byId('permalink').hash = 'run-' + key + '-' + name;
  }

  function choose(key) {
    render(key, selector.value);
    history.replaceState(null, '', byId('permalink').hash);
  }
  for (const button of buttons) button.onclick = () => choose(button.dataset.pair);
  selector.onchange = () => choose(mode);
  function follow() {
    const match = /^#run-(repeat|135m|360m)-([a-z-]+)$/.exec(location.hash);
    const valid = match && records[match[1]] && Object.hasOwn(cases, match[2]);
    const missing = location.hash.startsWith('#run-') && !valid;
    byId('missing-run').hidden = !missing;
    byId('viewer').hidden = missing;
    if (missing) {
      byId('missing-run').scrollIntoView({behavior: 'instant'});
    } else if (valid) {
      render(match[1], match[2]);
      byId('viewer').scrollIntoView({behavior: 'instant'});
    }
  }
  byId('recover').hash = 'run-repeat-restart';
  render('repeat', 'restart');
  window.addEventListener('hashchange', follow);
  follow();
})();
