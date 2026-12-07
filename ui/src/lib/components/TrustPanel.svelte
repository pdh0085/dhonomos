<script lang="ts" module>
	// Shared with the device header badge.
	export const trustBadge: Record<string, string> = {
		trusted: 'bg-emerald-100 text-emerald-800',
		untrusted: 'bg-amber-100 text-amber-800',
		unknown: 'bg-slate-200 text-slate-700'
	};
</script>

<script lang="ts">
	import { untrack } from 'svelte';
	import { api, ApiError, type Device, type Parameter, type Task } from '$lib/api';
	import ErrorBox from '$lib/components/ErrorBox.svelte';
	import Modal from '$lib/components/Modal.svelte';
	import { m } from '$lib/messages';
	import { session } from '$lib/session.svelte';
	import { formatTimeFull } from '$lib/time';

	let { device, onchanged }: { device: Device; onchanged: () => void } = $props();

	const PREFIX = 'Device.LocalAgent.ControllerTrust.';
	const DONE = ['succeeded', 'failed', 'cancelled', 'expired'];

	let snap = $state<Parameter[] | null>(null);
	let loadError = $state<unknown>(null);
	// Tasks: operator and up (same rule as ParameterTree).
	const canAct = $derived(!!session.me && session.me.role !== 'viewer');

	// Page replaces `device` on every refresh -> key loads on the id only.
	const deviceId = $derived(device.id);
	const trust = $derived(device.attributes?.usp_trust);
	const roles = $derived(
		(device.attributes?.usp_trust_roles ?? '')
			.split(',')
			.map((r) => r.trim())
			.filter(Boolean)
	);

	async function load() {
		// Page reuses the panel across devices -> drop a late answer for the previous one.
		const forId = deviceId;
		try {
			const rows = await api.parameters(forId, PREFIX);
			if (forId !== deviceId) return;
			snap = rows;
			loadError = null;
		} catch (e) {
			if (forId !== deviceId) return;
			loadError = e;
		}
	}

	// Snapshot age = newest row; rows are written per GPV, so older rows may lag behind.
	const storedAt = $derived.by<string | null>(() => {
		let best: string | null = null;
		let bestMs = -Infinity;
		for (const p of snap ?? []) {
			const ms = Date.parse(p.updated_at);
			if (!Number.isNaN(ms) && ms > bestMs) {
				bestMs = ms;
				best = p.updated_at;
			}
		}
		return best;
	});

	const byNum = (a: [number, unknown], b: [number, unknown]) => a[0] - b[0];

	interface Challenge {
		path: string;
		alias: string;
		description: string;
	}
	const challenges = $derived.by<Challenge[]>(() => {
		const out = new Map<number, Challenge>();
		const re = /^Device\.LocalAgent\.ControllerTrust\.Challenge\.(\d+)\.(Alias|Description)$/;
		for (const p of snap ?? []) {
			const hit = re.exec(p.path);
			if (!hit) continue;
			const n = Number(hit[1]);
			const c = out.get(n) ?? { path: `${PREFIX}Challenge.${n}.`, alias: '', description: '' };
			if (hit[2] === 'Alias') c.alias = p.value ?? '';
			else c.description = p.value ?? '';
			out.set(n, c);
		}
		return [...out.entries()].sort(byNum).map(([, c]) => c);
	});

	interface Permission {
		n: number;
		f: Record<string, string>;
	}
	interface Role {
		n: number;
		f: Record<string, string>;
		perms: Permission[];
	}
	const roleTable = $derived.by<Role[]>(() => {
		const out = new Map<number, { f: Record<string, string>; perms: Map<number, Permission> }>();
		const re = /^Device\.LocalAgent\.ControllerTrust\.Role\.(\d+)\.(?:Permission\.(\d+)\.)?(\w+)$/;
		for (const p of snap ?? []) {
			const hit = re.exec(p.path);
			if (!hit) continue;
			const n = Number(hit[1]);
			const r = out.get(n) ?? {
				f: {} as Record<string, string>,
				perms: new Map<number, Permission>()
			};
			if (hit[2] !== undefined) {
				const k = Number(hit[2]);
				const perm = r.perms.get(k) ?? { n: k, f: {} };
				perm.f[hit[3]] = p.value ?? '';
				r.perms.set(k, perm);
			} else {
				r.f[hit[3]] = p.value ?? '';
			}
			out.set(n, r);
		}
		return [...out.entries()].sort(byNum).map(([n, r]) => ({
			n,
			f: r.f,
			perms: [...r.perms.values()].sort((a, b) => a.n - b.n)
		}));
	});

	const roleName = (r: Role) => r.f.Alias || r.f.Name || `Role.${r.n}`;
	const permCols = $derived([
		['Targets', m.trust.targets],
		['Param', m.trust.param],
		['Obj', m.trust.obj],
		['InstantiatedObj', m.trust.instObj],
		['CommandEvent', m.trust.commandEvent],
		['Order', m.trust.order]
	]);

	function errText(e: unknown): string {
		if (e instanceof ApiError && e.status === 0) return m.errors.network;
		return e instanceof Error ? e.message : String(e);
	}

	// Cancel tokens, one per flow: bump -> that flow's poll stops, its late results are dropped.
	// Modal: bumped on open/close. Cert: own token, so the modal never cancels it.
	// Read: own token too -> closing the dialog does not drop a read started from it.
	let modalGen = 0;
	let certGen = 0;
	let readGen = 0;

	$effect(() => {
		// Panel gone -> stop every poll.
		return () => {
			modalGen++;
			certGen++;
			readGen++;
		};
	});

	/** Create + poll every 2 s up to 60 s. null = timeout or abandoned (`alive` false). */
	async function run(kind: string, payload: unknown, alive: () => boolean): Promise<Task | null> {
		let t = await api.createTask(deviceId, { kind, payload });
		// Created -> drop the payload (may hold the challenge value).
		payload = null;
		for (let i = 0; i < 30 && !DONE.includes(t.state); i++) {
			await new Promise((r) => setTimeout(r, 2000));
			if (!alive()) return null;
			try {
				t = await api.task(t.id);
			} catch {
				// transient read error -> keep polling
			}
		}
		return DONE.includes(t.state) ? t : null;
	}

	const failText = (t: Task) => t.error ?? m.trust.failed(t.state);
	const str = (v: unknown) => (typeof v === 'string' ? v : '');

	// Request role dialog.
	type Step = 'pick' | 'answer' | 'done';
	let open = $state(false);
	let step = $state<Step>('pick');
	let picked = $state('');
	let typed = $state('');
	let busy = $state(false);
	let flowError = $state('');
	let challengeId = $state('');
	let instruction = $state('');
	let instructionType = $state('');
	let valueType = $state('');
	// Secret: never logged, cleared on close/send.
	let value = $state('');
	let addMine = $state(true);
	let granted = $state<{
		assigned: string[];
		certAdded: boolean;
		certError: string;
	} | null>(null);

	function openDialog() {
		modalGen++;
		open = true;
		step = 'pick';
		picked = challenges[0]?.path ?? '';
		typed = '';
		busy = false;
		flowError = '';
		challengeId = '';
		instruction = '';
		instructionType = '';
		valueType = '';
		value = '';
		addMine = true;
		granted = null;
	}

	function closeDialog() {
		modalGen++;
		open = false;
		value = '';
		challengeId = '';
		busy = false;
	}

	async function requestChallenge(e: SubmitEvent) {
		e.preventDefault();
		const challenge = challenges.length ? picked : typed.trim();
		if (!challenge) return;
		const mine = modalGen;
		const alive = () => mine === modalGen;
		busy = true;
		flowError = '';
		try {
			const t = await run('request_challenge', { challenge }, alive);
			if (!alive()) return;
			if (!t) flowError = m.trust.timeout;
			else if (t.state !== 'succeeded') flowError = failText(t);
			else {
				const r = (t.result ?? {}) as Record<string, unknown>;
				challengeId = str(r.challenge_id);
				instruction = str(r.instruction);
				instructionType = str(r.instruction_type);
				valueType = str(r.value_type);
				step = 'answer';
			}
		} catch (err) {
			if (alive()) flowError = errText(err);
		} finally {
			if (alive()) busy = false;
		}
	}

	async function sendResponse(e: SubmitEvent) {
		e.preventDefault();
		if (!value) return;
		const mine = modalGen;
		const alive = () => mine === modalGen;
		busy = true;
		flowError = '';
		// Payload built inline -> no local copy of the value outlives the create call.
		const sending = run(
			'challenge_response',
			{ challenge_id: challengeId, value, add_my_certificate: addMine },
			alive
		);
		value = '';
		try {
			const t = await sending;
			if (!alive()) return;
			if (!t) flowError = m.trust.timeout;
			else if (t.state !== 'succeeded') flowError = failText(t);
			else {
				const r = (t.result ?? {}) as Record<string, unknown>;
				granted = {
					assigned: Array.isArray(r.assigned_role) ? r.assigned_role.map(String) : [],
					certAdded: r.certificate_added === true,
					certError: str(r.certificate_error)
				};
				challengeId = '';
				step = 'done';
				onchanged();
				load();
			}
		} catch (err) {
			if (alive()) flowError = errText(err);
		} finally {
			if (alive()) busy = false;
		}
	}

	// Read from device: GPV on the trust subtree, then reload the stored snapshot.
	let readBusy = $state(false);
	let readError = $state('');

	async function readDevice() {
		const mine = ++readGen;
		const alive = () => mine === readGen;
		readBusy = true;
		readError = '';
		try {
			const t = await run('get_parameter_values', { names: [PREFIX] }, alive);
			if (!alive()) return;
			if (!t) readError = m.trust.timeout;
			else if (t.state !== 'succeeded') readError = failText(t);
			// Reload either way: a partial read may still have stored rows.
			await load();
		} catch (err) {
			if (alive()) readError = errText(err);
		} finally {
			if (alive()) readBusy = false;
		}
	}

	// Add certificate (standalone).
	let certBusy = $state(false);
	let certMsg = $state('');
	let certError = $state('');

	async function addCertificate() {
		const mine = ++certGen;
		const alive = () => mine === certGen;
		certBusy = true;
		certMsg = '';
		certError = '';
		try {
			const t = await run('add_my_certificate', undefined, alive);
			if (!alive()) return;
			if (!t) certError = m.trust.timeout;
			else if (t.state !== 'succeeded') certError = failText(t);
			else {
				const r = (t.result ?? {}) as Record<string, unknown>;
				certMsg = m.trust.certificateAdded(str(r.controller) || m.common.none);
			}
		} catch (err) {
			if (alive()) certError = errText(err);
		} finally {
			if (alive()) certBusy = false;
		}
	}

	// Device switch (same panel, tab kept): drop every flow and the old snapshot, then load.
	$effect(() => {
		void deviceId;
		untrack(() => {
			readGen++;
			certGen++;
			readBusy = false;
			readError = '';
			certBusy = false;
			certMsg = '';
			certError = '';
			snap = null;
			loadError = null;
			closeDialog();
			load();
		});
	});

	const cell = 'px-3 py-2';
	const btn = 'rounded border border-slate-300 px-3 py-1.5 text-sm hover:bg-slate-100';
	const primary = 'rounded bg-teal-700 px-4 py-2 text-white hover:bg-teal-800 disabled:opacity-50';
</script>

<section class="mt-6">
	<h2 class="text-sm font-medium text-slate-700">{m.trust.title}</h2>
	<p class="mt-1 text-sm text-slate-600">{m.trust.intro}</p>

	<div class="mt-3 rounded-md border border-slate-200 bg-white p-4 text-sm">
		{#if trust}
			<span class="rounded px-2 py-0.5 text-xs {trustBadge[trust] ?? trustBadge.unknown}"
				>{m.trust.states[trust] ?? m.trust.states.unknown}</span
			>
			<p class="mt-3 text-slate-500">{m.trust.roles}</p>
			{#if roles.length}
				<ul class="mt-1 font-mono text-xs break-all">
					{#each roles as r (r)}<li>{r}</li>{/each}
				</ul>
			{:else}
				<p class="mt-1 text-slate-500">{m.trust.noRoles}</p>
			{/if}
		{:else}
			<p class="text-slate-500">{m.trust.notRead}</p>
			{#if snap?.length}<p class="mt-1 text-xs text-slate-500">{m.trust.cardVsTable}</p>{/if}
		{/if}

		{#if canAct}
			<div class="mt-4 flex flex-wrap items-center gap-2">
				<button type="button" onclick={openDialog} class={primary}>{m.trust.requestRole}</button>
				<button
					type="button"
					onclick={addCertificate}
					disabled={certBusy}
					title={m.trust.addCertificateHint}
					class="{btn} disabled:opacity-50">{m.trust.addCertificate}</button
				>
				{#if certBusy}<span class="text-slate-500">{m.trust.waiting}</span>{/if}
			</div>
			{#if certMsg}<p class="mt-2 rounded bg-emerald-50 px-3 py-2 text-emerald-800">
					{certMsg}
				</p>{/if}
			{#if certError}<p class="mt-2 rounded bg-red-50 px-3 py-2 break-words text-red-800">
					{certError}
				</p>{/if}
		{:else}
			<p class="mt-4 text-slate-500">{m.trust.viewerOnly}</p>
		{/if}
	</div>

	<div class="mt-4 flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h3 class="text-sm font-medium text-slate-700">{m.trust.tableStored}</h3>
			{#if snap !== null}<p class="text-xs text-slate-500">
					{storedAt ? m.trust.storedAt(formatTimeFull(storedAt)) : m.trust.neverStored}
				</p>{/if}
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<button type="button" onclick={load} disabled={readBusy} class="{btn} disabled:opacity-50"
				>{m.trust.reload}</button
			>
			{#if canAct}
				<button
					type="button"
					onclick={readDevice}
					disabled={readBusy}
					class="{btn} disabled:opacity-50">{m.trust.readDevice}</button
				>
			{/if}
		</div>
	</div>
	<p class="mt-1 text-xs text-slate-500">{m.trust.tableNote}</p>
	{#if readBusy}<p class="mt-2 text-sm text-slate-500">{m.trust.waiting}</p>{/if}
	{#if readError}<p class="mt-2 rounded bg-red-50 px-3 py-2 text-sm break-words text-red-800">
			{readError}
		</p>{/if}
	{#if loadError}
		<div class="mt-2"><ErrorBox error={loadError} onretry={load} /></div>
	{:else if snap === null}
		<p class="mt-2 text-slate-500">{m.common.loading}</p>
	{:else if roleTable.length === 0}
		<p class="mt-2 text-sm text-slate-500">{m.trust.tableEmpty}</p>
	{:else}
		{#each roleTable as r (r.n)}
			<div class="mt-2 rounded-md border border-slate-200 bg-white">
				<div class="flex flex-wrap items-center gap-2 px-3 py-2 text-sm">
					<span class="font-medium break-all">{roleName(r)}</span>
					<span class="font-mono text-xs text-slate-500">{PREFIX}Role.{r.n}.</span>
					{#if r.f.Enable !== undefined}<span class="text-xs text-slate-500"
							>{m.trust.enable}: {r.f.Enable}</span
						>{/if}
				</div>
				{#if r.perms.length === 0}
					<p class="border-t border-slate-100 px-3 py-2 text-sm text-slate-500">
						{m.trust.noPermissions}
					</p>
				{:else}
					<div class="overflow-x-auto border-t border-slate-100">
						<table class="stack min-w-full text-sm">
							<thead class="bg-slate-100 text-left text-slate-600">
								<tr>
									<th class={cell}>#</th>
									<th class={cell}>{m.trust.enable}</th>
									{#each permCols as [, label] (label)}<th class={cell}>{label}</th>{/each}
								</tr>
							</thead>
							<tbody>
								{#each r.perms as p (p.n)}
									<tr class="border-t border-slate-100 align-top">
										<td class={cell} data-label="#">{p.n}</td>
										<td class={cell} data-label={m.trust.enable}>{p.f.Enable ?? m.common.none}</td>
										{#each permCols as [key, label] (key)}
											<td
												class="{cell} font-mono text-xs {key === 'Targets' ? 'break-all' : ''}"
												data-label={label}>{p.f[key] || m.common.none}</td
											>
										{/each}
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
			</div>
		{/each}
	{/if}
</section>

{#if open}
	<Modal title={m.trust.requestRole} onclose={closeDialog}>
		{#if step === 'pick'}
			<form onsubmit={requestChallenge} class="space-y-3">
				{#if challenges.length}
					<fieldset class="space-y-2">
						<legend class="text-slate-600">{m.trust.challenge}</legend>
						{#each challenges as c (c.path)}
							<label class="flex items-start gap-2">
								<input
									type="radio"
									name="challenge"
									value={c.path}
									bind:group={picked}
									class="mt-1"
								/>
								<span class="min-w-0">
									<span class="font-medium break-all">{c.alias || c.path}</span>
									{#if c.description}<span class="block text-slate-600">{c.description}</span>{/if}
								</span>
							</label>
						{/each}
					</fieldset>
				{:else}
					<p class="text-slate-600">
						{m.trust.challengeNone(storedAt ? formatTimeFull(storedAt) : m.trust.neverStoredShort)}
					</p>
					<div class="flex flex-wrap items-center gap-2">
						<button
							type="button"
							onclick={readDevice}
							disabled={readBusy}
							class="{btn} disabled:opacity-50">{m.trust.readDevice}</button
						>
						{#if readBusy}<span class="text-slate-500">{m.trust.waiting}</span>{/if}
					</div>
					{#if readError}<p class="rounded bg-red-50 px-3 py-2 break-words text-red-800">
							{readError}
						</p>{/if}
					<label class="block"
						><span class="text-slate-600">{m.trust.challengePath}</span><input
							type="text"
							bind:value={typed}
							spellcheck="false"
							autocomplete="off"
							class="mt-1 block w-full rounded border-slate-300 font-mono text-base md:text-sm"
						/></label
					>
				{/if}
				<div class="flex flex-wrap items-center gap-2">
					<button class={primary} disabled={busy || !(challenges.length ? picked : typed.trim())}
						>{m.trust.request}</button
					>
					<button type="button" onclick={closeDialog} class={btn}>{m.common.cancel}</button>
					{#if busy}<span class="text-slate-500">{m.trust.waiting}</span>{/if}
				</div>
			</form>
		{:else if step === 'answer'}
			<form onsubmit={sendResponse} class="space-y-3">
				<div>
					<p class="text-slate-600">{m.trust.instruction}</p>
					{#if instructionType === '' || instructionType.startsWith('text/')}
						<p class="mt-1 rounded bg-slate-50 p-3 break-words whitespace-pre-wrap">
							{instruction || m.common.none}
						</p>
					{:else}
						<p class="mt-1 rounded bg-amber-50 p-3 break-words text-amber-900">
							{m.trust.instructionHidden(instructionType)}
						</p>
					{/if}
					{#if valueType}<p class="mt-1 text-xs text-slate-500">
							{m.trust.valueType(valueType)}
						</p>{/if}
				</div>
				<label class="block"
					><span class="text-slate-600">{m.trust.value}</span><input
						type="password"
						bind:value
						autocomplete="off"
						class="mt-1 block w-full rounded border-slate-300 text-base md:text-sm"
					/></label
				>
				<label class="flex items-center gap-2"
					><input type="checkbox" bind:checked={addMine} />
					<span>{m.trust.addMine}</span></label
				>
				<div class="flex flex-wrap items-center gap-2">
					<button class={primary} disabled={busy || !value}>{m.trust.send}</button>
					<button type="button" onclick={closeDialog} class={btn}>{m.common.cancel}</button>
					{#if busy}<span class="text-slate-500">{m.trust.waiting}</span>{/if}
				</div>
			</form>
		{:else if granted}
			<div class="space-y-3">
				<p class="rounded bg-emerald-50 px-3 py-2 font-medium text-emerald-800">
					{m.trust.granted}
				</p>
				<div>
					<p class="text-slate-600">{m.trust.assigned}</p>
					{#if granted.assigned.length}
						<ul class="mt-1 font-mono text-xs break-all">
							{#each granted.assigned as r (r)}<li>{r}</li>{/each}
						</ul>
					{:else}
						<p class="mt-1 text-slate-500">{m.trust.noRoles}</p>
					{/if}
				</div>
				<p>{granted.certAdded ? m.trust.certYes : m.trust.certNo}</p>
				{#if granted.certError}<p class="rounded bg-red-50 px-3 py-2 break-words text-red-800">
						{granted.certError}
					</p>{/if}
				<button type="button" onclick={closeDialog} class={btn}>{m.common.close}</button>
			</div>
		{/if}
		{#if flowError}<p class="mt-3 rounded bg-red-50 px-3 py-2 break-words text-red-800">
				{flowError}
			</p>{/if}
	</Modal>
{/if}
