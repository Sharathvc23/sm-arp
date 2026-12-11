const cases = {
  home: {
    context: 'Personal · home repair',
    title: 'Get the right part. See the decision.',
    description: 'A washing machine needs a replacement pump. The delivered part is checked against the request.',
    expected: 'The requester accepts a matching pump and rejects a different one.'
  },
  cafe: {
    context: 'SMB · café refrigeration',
    title: 'Restore the café refrigerator.',
    description: 'The café orders a compressor. Its supplier and inspector record what arrived and whether it matches.',
    expected: 'The café can reject the wrong compressor with a signed record of why.'
  },
  robot: {
    context: 'Enterprise · warehouse robot',
    title: 'Return the robot to service.',
    description: 'A replacement battery is requested for a warehouse robot. The delivery evidence here is simulated.',
    expected: 'A mismatched battery is rejected before the requester signs acceptance.'
  }
};

const $ = id => document.getElementById(id);
const tabs = [...document.querySelectorAll('[data-market]')];
let market = 'home';
let story = null;
let recentRuns = [];

function setText(id, value) { $(id).textContent = value; }

function selectMarket(next) {
  market = next;
  const selected = cases[next];
  for (const tab of tabs) tab.setAttribute('aria-pressed', String(tab.dataset.market === next));
  setText('demo-context', selected.context);
  setText('demo-title', selected.title);
  setText('task-description', selected.description);
  setText('expected-behavior', selected.expected);
  $('delivery-path').value = 'accepted';
  const latest = recentRuns.find(item => item.case_id === next);
  if (latest) loadStory(latest.id, 'Recorded run');
  else showEmpty();
}

function showEmpty() {
  story = null;
  $('outcome').classList.remove('rejected');
  setText('run-origin', 'No run selected');
  setText('run-id', '');
  setText('test-status', 'READY');
  setText('verdict', 'Run an exchange to observe the outcome.');
  setText('outcome-detail', 'Try the wrong-part path to see the same agents record a rejection.');
  $('metrics').replaceChildren();
  $('trace').replaceChildren();
  $('selected-event').hidden = true;
  setText('event-count', '');
  setText('evidence-context', 'Select or run an exchange above');
  $('result-placeholder').hidden = false;
  $('checks').replaceChildren();
  setText('raw-evidence', 'No run selected.');
  $('open-record').setAttribute('aria-disabled', 'true');
  $('open-record').href = '#evidence';
  $('download-record').disabled = true;
}

function metric(value, label) {
  const box = document.createElement('div');
  box.className = 'metric';
  const strong = document.createElement('strong');
  strong.textContent = value;
  const caption = document.createElement('span');
  caption.textContent = label;
  box.append(strong, caption);
  return box;
}

function traceStep(number, title, copy) {
  const li = document.createElement('li');
  const button = document.createElement('button');
  button.type = 'button';
  button.setAttribute('aria-pressed', 'false');
  const small = document.createElement('small');
  small.textContent = `STEP ${number}`;
  button.append(small, document.createTextNode(title));
  button.addEventListener('click', () => {
    for (const other of $('trace').querySelectorAll('button')) other.setAttribute('aria-pressed', 'false');
    button.setAttribute('aria-pressed', 'true');
    setText('event-title', title.toUpperCase());
    setText('event-copy', copy);
    $('selected-event').hidden = false;
  });
  li.append(button);
  return li;
}

function addCheck(text) {
  const item = document.createElement('li');
  const mark = document.createElement('span');
  mark.className = 'check-mark';
  mark.setAttribute('aria-hidden', 'true');
  mark.textContent = '✓';
  item.append(mark, document.createTextNode(text));
  $('checks').append(item);
}

function render(current, origin) {
  story = current;
  const accepted = current.outcome === 'accepted';
  $('outcome').classList.toggle('rejected', !accepted);
  setText('run-origin', origin);
  setText('run-id', current.id);
  setText('test-status', accepted ? 'ACCEPTED' : 'REJECTED AS EXPECTED');
  setText('verdict', accepted ? 'The requested part was accepted.' : 'The wrong part was rejected.');
  setText('outcome-detail', `${current.case_label} · ${current.task}. The agents recorded the outcome and the monitor signed the status it observed.`);
  $('metrics').replaceChildren(
    metric(current.ordered_part, 'ORDERED PART'),
    metric(current.artifact.delivered_sku, 'DELIVERED PART'),
    metric(accepted ? 'Accepted' : 'Rejected', 'REQUESTER DECISION')
  );
  const steps = [
    ['Agreement', `The requester signed a request for ${current.ordered_part}. The supplier witnessed it.`],
    ['Delivery', `The supplier signed a delivery record for ${current.artifact.delivered_sku}.`],
    ['Inspection', accepted ? 'The inspector reported a matching part.' : 'The inspector reported a different part.'],
    ['Decision', accepted ? 'The requester signed acceptance.' : 'The requester signed rejection.'],
    ['Checkpoint', 'The monitor checked the status log and signed the checkpoint it observed.']
  ];
  $('trace').replaceChildren(...steps.map(([title, copy], index) => traceStep(index + 1, title, copy)));
  $('selected-event').hidden = true;
  setText('event-count', '5 recorded steps');
  setText('evidence-context', `${current.case_label} · ${current.outcome}`);
  $('result-placeholder').hidden = true;
  $('checks').replaceChildren();
  addCheck(`Signed exchange recorded: ${current.checks.exchange}.`);
  addCheck(accepted ? 'Inspector attested that the part matches.' : 'Inspector attested that the part does not match.');
  addCheck(`Requester signed ${current.outcome}.`);
  addCheck('Monitor attested to the task-status checkpoint.');
  setText('execution-copy', 'The requester found each agent through NANDA Index, then exchanged signed records with the supplier, inspector, and monitor.');
  const details = $('execution-agents');
  details.replaceChildren();
  for (const [role, action] of [['Requester', 'Opened the task and signed the decision.'], ['Supplier', 'Witnessed the request and signed delivery.'], ['Inspector', 'Checked the part data and signed its result.'], ['Monitor', 'Replayed the status log and signed a checkpoint.']]) {
    const entry = document.createElement('p');
    const strong = document.createElement('strong');
    strong.textContent = role;
    entry.append(strong, document.createTextNode(action));
    details.append(entry);
  }
  const url = `/api/runs/${encodeURIComponent(current.id)}`;
  $('open-record').href = url;
  $('open-record').setAttribute('aria-disabled', 'false');
  $('download-record').disabled = false;
  setText('raw-evidence', JSON.stringify(current, null, 2));
}

async function loadStory(id, origin) {
  try {
    const response = await fetch(`/api/runs/${encodeURIComponent(id)}`);
    if (!response.ok) throw new Error('record_unavailable');
    const loaded = await response.json();
    if (market === loaded.case) render(loaded, origin);
  } catch { showEmpty(); }
}

async function loadRecent() {
  try {
    const response = await fetch('/api/runs');
    if (!response.ok) throw new Error('runs_unavailable');
    recentRuns = (await response.json()).runs;
    selectMarket(market);
  } catch { showEmpty(); }
}

async function loadDiscovery() {
  try {
    const response = await fetch('/api/discovery');
    if (!response.ok) throw new Error('discovery_unavailable');
    const result = await response.json();
    const verified = Object.values(result).filter(item => item.verified).length;
    setText('discovery-status', `${verified} of 4 Index registrations verified`);
    for (const card of document.querySelectorAll('.agent')) {
      card.classList.toggle('unavailable', !result[card.dataset.role]?.verified);
    }
  } catch { setText('discovery-status', 'Index status unavailable'); }
}

async function run() {
  const button = $('run-exchange');
  button.disabled = true;
  setText('request-status', 'Agents are discovering one another and signing the exchange…');
  try {
    const response = await fetch('/api/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ case_id: market, wrong_part: $('delivery-path').value === 'wrong' })
    });
    const started = await response.json();
    if (!response.ok) throw new Error(started.detail || 'The exchange could not complete.');
    const record = await fetch(started.url);
    if (!record.ok) throw new Error('The signed record could not be loaded.');
    render(await record.json(), 'Live run');
    setText('request-status', 'Exchange complete. Inspect the signed record below.');
    await loadDiscovery();
  } catch (error) {
    setText('request-status', error.message);
  } finally { button.disabled = false; }
}

for (const tab of tabs) tab.addEventListener('click', () => selectMarket(tab.dataset.market));
$('run-exchange').addEventListener('click', run);
for (const tab of document.querySelectorAll('[data-view]')) {
  tab.addEventListener('click', () => {
    for (const other of document.querySelectorAll('[data-view]')) {
      const active = other === tab;
      other.setAttribute('aria-selected', String(active));
      other.tabIndex = active ? 0 : -1;
      $(other.getAttribute('aria-controls')).hidden = !active;
    }
  });
}
$('download-record').addEventListener('click', () => {
  if (!story) return;
  const blob = new Blob([JSON.stringify(story, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `${story.id}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

loadRecent();
loadDiscovery();
