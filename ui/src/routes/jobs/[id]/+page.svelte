<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { api, ago, download, type DeviceFilter, type Job, type JobMember } from '$lib/api';
	import ErrorBox from '$lib/components/ErrorBox.svelte';
	import JobProgress from '$lib/components/JobProgress.svelte';
	import Modal from '$lib/components/Modal.svelte';
	import JobReview, {
		policyLines,
		windowText,
		type JobPolicy,
		type ReviewLine
	} from '$lib/components/JobReview.svelte';
	import { m } from '$lib/messages';
	import { can } from '$lib/roles';
	import { session } from '$lib/session.svelte';
	import { formatTime, formatTimeFull } from '$lib/time';
	import { stateColor } from '../state';

	const id = $derived(page.params.id ?? '');
	let job = $state<Job | null>(null);
	// First page (refreshed every 3 s) + pages from Load more (kept across refresh).
	let failures = $state<JobMember[]>([]);
	let moreFailures = $state<JobMember[]>([]);
	let moreBusy = $state(false);
	let moreError = $state<unknown>(null);
	// +1 on job id change -> a Load more still in flight is discarded.
	let moreGen = 0;
	// Retry dialog: open -> confirm -> new draft job.
	let retryOpen = $state(false);
	let retryBusy = $state(false);
	let retryError = $state<unknown>(null);
	let error = $state<unknown>(null);
	let notice = $state('');
	// Draft start -> review dialog with fresh typed count (same as /jobs/new).
	let reviewing = $state(false);

	async function load() {
		const at = id;
		try {
			const [j, f] = await Promise.all([api.job(at), api.jobMembers(at, 'failed')]);
			// Id changed while waiting -> response belongs to the old job.
			if (at !== id) return;
			// Known limit: new failure inside an already loaded range -> shows after page reload.
			job = j;
			failures = f;
			error = null;
		} catch (e) {
			if (at === id) error = e;
		}
	}

	// Retry -> goto(/jobs/<new id>) reuses this component -> drop old job's state on id change.
	$effect(() => {
		void id;
		job = null;
		failures = [];
		moreFailures = [];
		moreGen++;
		moreError = null;
		notice = '';
		reviewing = false;
		retryOpen = false;
		retryError = null;
		load();
		const timer = setInterval(load, 3000);
		return () => clearInterval(timer);
	});

	// Refresh shows job left draft (other user/tab) -> review no longer valid.
	$effect(() => {
		if (reviewing && job && job.state !== 'draft') reviewing = false;
	});

	// Stored policy: server sends unset options as null; JobReview checks undefined.
	function reviewPolicy(p: Record<string, unknown>): JobPolicy {
		return Object.fromEntries(
			Object.entries(p).filter(([, v]) => v !== null && v !== undefined)
		) as unknown as JobPolicy;
	}

	// Same lines as /jobs/new; stored filter may carry nulls or empty lists.
	function targetLines(t: DeviceFilter): string[] {
		const l: string[] = [];
		if (t.protocol) l.push(`${m.devices.protocol}: ${t.protocol.toUpperCase()}`);
		if (t.oui) l.push(`${m.jobs.oui}: ${t.oui}`);
		if (t.product_class) l.push(`${m.jobs.productClass}: ${t.product_class}`);
		if (t.software_version?.length) l.push(`${m.jobs.versions}: ${t.software_version.join(', ')}`);
		if (t.tags?.length) l.push(`${m.jobs.tags}: ${t.tags.join(', ')}`);
		if (t.attributes && Object.keys(t.attributes).length)
			l.push(
				`${m.jobs.attributes}: ${Object.entries(t.attributes)
					.map(([k, v]) => `${k}=${v}`)
					.join(', ')}`
			);
		if (t.expression) l.push(`${m.jobs.expression}: ${t.expression}`);
		return l;
	}

	// Top-level scalars + values[i] as name = value. Secret values come masked from the API.
	function taskLines(payload: unknown): ReviewLine[] {
		if (!payload || typeof payload !== 'object') return [];
		const l: ReviewLine[] = [];
		for (const [k, v] of Object.entries(payload as Record<string, unknown>)) {
			if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean')
				l.push({ label: k, value: String(v) });
		}
		const values = (payload as { values?: unknown }).values;
		if (Array.isArray(values))
			for (const v of values as { name?: unknown; value?: unknown }[])
				if (v && typeof v === 'object')
					l.push({ label: String(v.name ?? ''), value: String(v.value ?? '') });
		return l;
	}

	// Dedupe by device_id: dispatch order may shift while the job runs.
	const shownFailures = $derived.by(() => {
		const seen = new Set(failures.map((f) => f.device_id));
		const out = [...failures];
		for (const f of moreFailures)
			if (!seen.has(f.device_id)) {
				seen.add(f.device_id);
				out.push(f);
			}
		return out;
	});

	async function loadMore() {
		const at = id;
		const gen = moreGen;
		moreBusy = true;
		moreError = null;
		try {
			const offset = failures.length + moreFailures.length;
			const rows = await api.jobMembers(at, 'failed', offset);
			if (at !== id || gen !== moreGen) return;
			moreFailures = [...moreFailures, ...rows];
		} catch (e) {
			if (at === id) moreError = e;
		} finally {
			moreBusy = false;
		}
	}

	// Loaded failures by error text (first 100 chars); top 10 + rest as "other".
	const errorGroups = $derived.by(() => {
		const counts = new Map<string, number>();
		for (const f of shownFailures) {
			const key = (f.error ?? '').trim().slice(0, 100) || m.jobs.noErrorText;
			counts.set(key, (counts.get(key) ?? 0) + 1);
		}
		const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1]);
		const top = sorted.slice(0, 10).map(([text, n]) => ({ text, n }));
		const rest = sorted.slice(10).reduce((sum, [, n]) => sum + n, 0);
		if (rest > 0) top.push({ text: m.jobs.other, n: rest });
		return top;
	});

	// Retry only after the job stops sending; viewer -> no button.
	const canRetry = $derived(
		!!job &&
			can('operator') &&
			job.counts.failed > 0 &&
			['completed', 'cancelled', 'paused'].includes(job.state)
	);
	// API masks secret payload values -> copy would send '********'; refuse up front.
	const payloadMasked = $derived(
		!!job && JSON.stringify(job.task.payload ?? null).includes('********')
	);

	// Server redact_url drops `user:pass@` without a mask + cuts query to `?********`
	// -> URL slot may look complete but is not; refuse for every kind it redacts.
	function urlRedacted(kind: string, payload: unknown): boolean {
		if (!payload || typeof payload !== 'object') return false;
		const p = payload as Record<string, unknown>;
		const isStr = (v: unknown) => typeof v === 'string';
		switch (kind) {
			case 'upload':
				return isStr(p.url);
			case 'diagnostic':
				return (
					!!p.params && typeof p.params === 'object' && isStr((p.params as { url?: unknown }).url)
				);
			case 'operate':
				return (
					!!p.input &&
					typeof p.input === 'object' &&
					Object.entries(p.input as Record<string, unknown>).some(
						([k, v]) => k.toLowerCase() === 'url' && isStr(v)
					)
				);
			default:
				return false;
		}
	}
	const payloadUrl = $derived(!!job && urlRedacted(job.task.kind, job.task.payload));

	// All failed device_ids: pages of 1000 (server max) until a short page.
	async function allFailedIds(jobId: string): Promise<string[]> {
		const ids = new Set<string>();
		for (let offset = 0; ; offset += 1000) {
			const rows = await api.jobMembers(jobId, 'failed', offset, 1000);
			for (const f of rows) ids.add(f.device_id);
			if (rows.length < 1000) break;
		}
		return [...ids];
	}

	// Same task + policy, target = failed devices, start: false -> draft; Start reviews as usual.
	async function createRetry() {
		const at = id;
		const src = job;
		if (!src || src.id !== at) return;
		retryBusy = true;
		retryError = null;
		try {
			const device_ids = await allFailedIds(at);
			if (at !== id) return;
			// Empty device_ids = no filter = every active device -> never send.
			if (device_ids.length === 0) {
				retryError = m.jobs.retryNone;
				return;
			}
			const created = await api.createJob({
				name: `${src.name} (retry)`,
				target: { device_ids },
				task: src.task,
				policy: src.policy,
				start: false
			});
			if (at !== id) return;
			retryOpen = false;
			await goto(`/jobs/${created.id}`);
		} catch (e) {
			if (at === id) retryError = e;
		} finally {
			retryBusy = false;
		}
	}

	async function startReviewed() {
		await api.jobAction(id, 'start');
		reviewing = false;
		notice = '';
		await load();
	}

	async function act(action: string) {
		if (action === 'start') {
			reviewing = true;
			return;
		}
		if (action === 'cancel' && !confirm(m.jobs.confirmCancel)) return;
		if (
			action === 'approve' &&
			!confirm(m.jobs.confirmApprove(job?.stages?.[(job?.stage ?? 0) + 1]))
		)
			return;
		notice = '';
		try {
			job = await api.jobAction(id, action);
		} catch (e) {
			notice = e instanceof Error ? e.message : String(e);
		}
	}

	// Viewer (or role not known yet) -> no actions; also hides the four-eyes note below.
	const actions = $derived.by(() => {
		if (!job || !can('operator')) return [];
		const last = (job.stages?.length ?? 1) - 1;
		switch (job.state) {
			case 'draft':
				return ['start', 'cancel'];
			case 'running':
				return ['pause', 'cancel'];
			case 'paused':
				return [...(job.stage < last ? ['approve'] : []), 'resume', 'cancel'];
			default:
				return [];
		}
	});
	// Four-eyes + caller is the creator -> server refuses start/approve; disable up front.
	// approval_required absent (older server) -> false.
	const ownJob = $derived(
		!!job?.approval_required && !!job.created_by && session.me?.name === job.created_by
	);
	const blocked = (a: string) => ownJob && (a === 'start' || a === 'approve');

	// Change record: what was sent, to whom, how.
	const policy = $derived(job ? reviewPolicy(job.policy) : null);
	const taskItems = $derived(job ? taskLines(job.task.payload) : []);
	const targetItems = $derived(job ? targetLines(job.target) : []);
	const times = $derived(
		job
			? [
					{ label: m.jobs.record.created, at: job.created_at },
					{ label: m.jobs.record.started, at: job.started_at },
					{ label: m.jobs.record.finished, at: job.finished_at }
				]
			: []
	);

	const countKeys = [
		'queued',
		'dispatched',
		'verifying',
		'succeeded',
		'failed',
		'cancelled'
	] as const;
</script>

<a href="/jobs" class="text-sm text-teal-800 hover:underline">← {m.jobs.back}</a>

{#if error}
	<div class="mt-4"><ErrorBox {error} onretry={load} /></div>
{:else if !job}
	<p class="mt-4 text-slate-500">{m.common.loading}</p>
{:else}
	<section class="mt-3 rounded-md border border-slate-200 bg-white p-4">
		<div class="flex flex-wrap items-start gap-4">
			<div class="min-w-0">
				<h1 class="text-xl font-semibold break-words">{job.name}</h1>
				<p class="text-sm text-slate-600">
					{m.tasks.kinds[job.task.kind] ?? job.task.kind} · {m.jobs.ofTotal(
						job.counts.succeeded + job.counts.failed + job.counts.cancelled,
						job.total
					)}
				</p>
			</div>
			<div class="ml-auto flex flex-wrap items-center gap-2">
				<span class="rounded px-2 py-0.5 text-xs {stateColor[job.state] ?? ''}">{job.state}</span>
				<button
					onclick={() =>
						download(`/jobs/${job?.id}/members.csv`, `job-${job?.id}.csv`).catch(
							(e) => (error = e)
						)}
					class="rounded border border-slate-300 px-3 py-2.5 text-sm hover:bg-slate-100 md:py-1.5"
					>{m.common.exportCsv}</button
				>
				{#if canRetry}
					<button
						onclick={() => {
							retryError = null;
							retryOpen = true;
						}}
						disabled={payloadMasked || payloadUrl || retryBusy}
						class="rounded border border-slate-300 px-3 py-2.5 text-sm hover:bg-slate-100 disabled:opacity-50 md:py-1.5"
						>{retryBusy ? m.jobs.retryCreating : m.jobs.retry}</button
					>
				{/if}
				{#each actions as a (a)}
					<button
						onclick={() => act(a)}
						disabled={blocked(a)}
						class="rounded border px-3 py-2.5 text-sm disabled:opacity-50 md:py-1.5 {a === 'cancel'
							? 'border-red-300 text-red-700 hover:bg-red-50'
							: 'border-slate-300 hover:bg-slate-100'}">{m.jobs.actions[a]}</button
					>
				{/each}
			</div>
		</div>
		{#if canRetry && payloadMasked}
			<p class="mt-3 rounded bg-slate-100 px-3 py-2 text-sm">{m.jobs.retryMasked}</p>
		{:else if canRetry && payloadUrl}
			<p class="mt-3 rounded bg-slate-100 px-3 py-2 text-sm">{m.jobs.retryUrl}</p>
		{/if}
		{#if retryOpen}
			<Modal title={m.jobs.retry} onclose={() => !retryBusy && (retryOpen = false)}>
				<p>{m.jobs.retryConfirm(job.counts.failed)}</p>
				{#if retryError}
					<div class="mt-3"><ErrorBox error={retryError} onretry={createRetry} /></div>
				{/if}
				<div class="mt-4 flex flex-wrap justify-end gap-2">
					<button
						type="button"
						onclick={() => (retryOpen = false)}
						disabled={retryBusy}
						class="rounded border border-slate-300 px-3 py-2.5 text-sm hover:bg-slate-100 disabled:opacity-50 md:py-1.5"
						>{m.common.cancel}</button
					>
					<button
						type="button"
						onclick={createRetry}
						disabled={retryBusy}
						class="rounded bg-teal-700 px-3 py-2.5 text-sm text-white hover:bg-teal-800 disabled:opacity-50 md:py-1.5"
						>{retryBusy ? m.jobs.retryCreating : m.jobs.retry}</button
					>
				</div>
			</Modal>
		{/if}
		{#if actions.some(blocked)}
			<p class="mt-3 rounded bg-slate-100 px-3 py-2 text-sm">{m.jobs.fourEyesNote}</p>
		{/if}
		{#if reviewing}
			<JobReview
				target={job.target}
				policy={policy ?? reviewPolicy(job.policy)}
				taskLabel={m.tasks.kinds[job.task.kind] ?? job.task.kind}
				taskLines={taskLines(job.task.payload)}
				targetLines={targetLines(job.target)}
				onstart={startReviewed}
				oncancel={() => (reviewing = false)}
			/>
		{/if}
		{#if job.reason}
			<p class="mt-3 rounded bg-amber-50 px-3 py-2 text-sm text-amber-900">{job.reason}</p>
		{/if}
		{#if notice}<p class="mt-3 rounded bg-slate-100 px-3 py-2 text-sm">{notice}</p>{/if}

		<div class="mt-4"><JobProgress counts={job.counts} total={job.total} /></div>
		<dl class="mt-4 grid grid-cols-3 gap-3 text-sm md:grid-cols-6">
			{#each countKeys as k (k)}
				<div>
					<dt class="text-slate-500">{m.jobs.counts[k]}</dt>
					<dd class="text-lg font-semibold tabular-nums">{job.counts[k]}</dd>
				</div>
			{/each}
		</dl>

		{#if job.stages}
			<div class="mt-4 flex flex-wrap items-center gap-2 text-sm">
				<span class="text-slate-500">{m.jobs.stage}</span>
				{#each job.stages as pct, i (i)}
					<span
						class="rounded-full px-3 py-1 text-xs {i < job.stage
							? 'bg-emerald-100 text-emerald-800'
							: i === job.stage
								? 'bg-teal-700 text-white'
								: 'bg-slate-100 text-slate-500'}">{pct}%</span
					>
				{/each}
			</div>
		{/if}
		<p class="mt-3 text-xs text-slate-500">
			{m.jobs.created}
			<span title={formatTimeFull(job.created_at)}>{ago(job.created_at)}</span>
		</p>
	</section>

	<section class="mt-4 rounded-md border border-slate-200 bg-white p-4 text-sm">
		<h2 class="mb-2 font-medium text-slate-700">{m.jobs.record.title}</h2>
		<dl class="grid grid-cols-1 gap-x-4 gap-y-1 md:grid-cols-[14rem_1fr]">
			<dt class="text-slate-600">{m.jobs.record.createdBy}</dt>
			<dd class="mb-1 font-mono break-all md:mb-0">{job.created_by ?? '—'}</dd>
			{#each times as t (t.label)}
				<dt class="text-slate-600">{t.label}</dt>
				<dd class="mb-1 tabular-nums md:mb-0" title={formatTimeFull(t.at)}>{formatTime(t.at)}</dd>
			{/each}
			<dt class="text-slate-600">{m.jobs.record.target}</dt>
			<dd class="mb-1 md:mb-0">
				{#if targetItems.length}
					<ul class="space-y-0.5">
						{#each targetItems as t, i (i)}<li class="break-all">{t}</li>{/each}
					</ul>
				{:else}
					<span class="font-medium text-amber-800">{m.jobs.allActive}</span>
				{/if}
			</dd>
			<dt class="text-slate-600">{m.jobs.record.task}</dt>
			<dd class="mb-1 md:mb-0">{m.tasks.kinds[job.task.kind] ?? job.task.kind}</dd>
			{#each taskItems as l, i (i)}
				<dt class="break-all text-slate-600 md:pl-3">{l.label}</dt>
				<dd class="mb-1 font-mono text-xs break-all md:mb-0 md:text-sm">{l.value}</dd>
			{/each}
			{#if policy}
				{#each policyLines(policy) as l, i (i)}
					<dt class="text-slate-600">{l.label}</dt>
					<dd class="mb-1 font-mono text-xs break-all md:mb-0 md:text-sm">{l.value}</dd>
				{/each}
				<dt class="text-slate-600">{m.jobs.record.window}</dt>
				<dd class="mb-1 break-words md:mb-0">{windowText(policy)}</dd>
			{/if}
			{#if job.reason}
				<dt class="text-slate-600">{m.jobs.record.reason}</dt>
				<dd class="mb-1 break-words md:mb-0">{job.reason}</dd>
			{/if}
		</dl>
	</section>

	<h2 class="mt-6 mb-2 text-sm font-medium text-slate-700">
		{job.counts.failed > 0
			? m.jobs.failuresShown(shownFailures.length, job.counts.failed)
			: m.jobs.failures}
	</h2>
	{#if shownFailures.length === 0}
		<p class="text-sm text-slate-500">{m.jobs.noFailures}</p>
	{:else}
		<div class="mb-3 rounded-md border border-slate-200 bg-white p-3 text-sm">
			<h3 class="mb-1 text-slate-600">{m.jobs.byErrorLoaded(shownFailures.length)}</h3>
			<ul class="space-y-1">
				{#each errorGroups as g (g.text)}
					<li class="flex items-start gap-3">
						<span class="w-12 shrink-0 text-right font-semibold tabular-nums">{g.n}</span>
						<span class="min-w-0 break-words">{g.text}</span>
					</li>
				{/each}
			</ul>
		</div>
		<div class="overflow-x-auto rounded-md border border-slate-200 bg-white">
			<table class="stack min-w-full text-sm">
				<thead class="bg-slate-100 text-left text-slate-600">
					<tr
						><th class="px-3 py-2">{m.jobs.device}</th><th class="px-3 py-2">{m.jobs.error}</th><th
							class="px-3 py-2">{m.events.when}</th
						></tr
					>
				</thead>
				<tbody>
					{#each shownFailures as f (f.device_id)}
						<tr class="border-t border-slate-100">
							<td class="px-3 py-1.5 font-mono" data-label={m.jobs.device}
								><a
									href="/devices/{f.device_id}{f.task_id ? `?task=${f.task_id}` : ''}"
									class="text-teal-800 hover:underline">{f.device ?? f.device_id}</a
								></td
							>
							<td class="px-3 py-1.5 break-words" data-label={m.jobs.error}>{f.error ?? ''}</td>
							<td
								class="px-3 py-1.5 text-slate-500"
								data-label={m.events.when}
								title={formatTimeFull(f.finished_at)}>{ago(f.finished_at)}</td
							>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
		{#if moreError}
			<div class="mt-3"><ErrorBox error={moreError} onretry={loadMore} /></div>
		{/if}
		{#if shownFailures.length < job.counts.failed}
			<button
				type="button"
				onclick={loadMore}
				disabled={moreBusy}
				class="mt-3 rounded border border-slate-300 px-3 py-2.5 text-sm hover:bg-slate-100 disabled:opacity-50 md:py-1.5"
				>{moreBusy ? m.common.loading : m.jobs.loadMore}</button
			>
		{/if}
	{/if}
{/if}
