const LABELS = { ready: ['Mining ready', 'good'], setup: ['Needs an address', 'busy'], syncing: ['Node is syncing', 'busy'], waiting: ['Waiting', 'busy'] };

function rate(id, value) {
	const [text, unit] = si(value, 'H/s');
	set(id, text);
	set(`${id}-unit`, unit);
}

function blockStatus(b) {
	if (b.result !== 'accepted') return [`Not accepted: ${b.result}`, 'error'];
	if (b.confirmations === -1) return ['Orphaned', 'error'];
	if (b.confirmations >= 60) return 'Confirmed, can be spent';
	return b.confirmations ? `${number(b.confirmations)} confirmation${b.confirmations === 1 ? '' : 's'}` : 'Accepted';
}

function show(s) {
	const [label, tone] = LABELS[s.state];
	set('pill', label);
	$('pill').dataset.tone = tone;
	const sync = s.state === 'syncing' ? ` Block ${number(s.sync.height)} of ${number(s.sync.target)}.` : '';
	set('message', s.message + sync);

	rate('rate', s.hashrate['10m']);
	rate('hour', s.hashrate['1h']);
	rate('net', s.networkHashrate);
	set('miners', s.miners);
	set('height', number(s.height));
	set('txs', s.transactions === null ? '\u00a0' : `${number(s.transactions)} transactions`);
	set('time', s.secondsPerBlock ? duration(s.secondsPerBlock) : '–');
	set('found', number(s.blocksFound));

	const p = s.payout;
	set('payout', p.address || 'not set');
	set('reward', p.reward ? `${(p.reward / 1e12).toFixed(6)} XMR` : '–');
	set('stratum', s.stratum);
	set('example', `./brsminer -a randomx -o ${s.stratum} -u rig1`);
	set('example-arm', `./arm-xmr-miner -o ${s.stratum} -u rig1`);

	set('miner-count', s.miners || '');
	fillTable('miner-rows', s.workers.map((w) => ({ off: !w.connections, cells: [
		w.name, w.address || 'Offline', [si(w.hashrate10m, 'H/s').join(' '), 'num'], [si(w.hashrate1h, 'H/s').join(' '), 'num'],
		[number(w.difficulty), 'num'], [number(w.accepted), 'num'], [number(w.stale), 'num'], [number(w.invalid), 'num'],
		[ago(w.lastShare), 'num']] })), 'No miners have connected yet');
	fillTable('block-rows', s.blocks.map((b) => ({ cells: [
		new Date(b.time * 1000).toLocaleString(), [number(b.height), 'num'], b.worker, blockStatus(b), b.hash] })), 'No blocks found yet');
}

async function refresh() {
	try {
		show(await getJson('api/status'));
		$('offline').hidden = true;
	} catch {
		$('offline').hidden = false;
	}
}

$('payout-form').addEventListener('submit', async (event) => {
	event.preventDefault();
	const result = $('payout-result');
	$('payout-save').disabled = true;
	result.className = 'hint';
	result.textContent = 'Saving…';
	try {
		const response = await fetch('api/payout', { method: 'POST', headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ address: $('payout-input').value.trim() }) });
		const reply = await response.json();
		if (!response.ok) throw new Error(reply.error);
		result.textContent = 'Saved. Your miners reconnect by themselves.';
		$('payout-input').value = '';
	} catch (error) {
		result.className = 'hint error';
		result.textContent = error.message;
	}
	$('payout-save').disabled = false;
	refresh();
});

every(3, refresh);
followLog();
