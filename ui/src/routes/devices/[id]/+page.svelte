<script lang="ts">
	import { page } from '$app/state';
	import {
		api,
		ago,
		ApiError,
		contactBadgeClass,
		type Device,
		type DeviceEvent,
		type Parameter,
		type ScriptTrace as ScriptTraceData,
		type Task
	} from '$lib/api';
	import ScriptTrace from '$lib/components/ScriptTrace.svelte';
	import DeviceLabels from '$lib/components/DeviceLabels.svelte';
	import ErrorBox from '$lib/components/ErrorBox.svelte';
	import BackupsPanel from '$lib/components/BackupsPanel.svelte';
	import CertificatesPanel from '$lib/components/CertificatesPanel.svelte';
	import TrustPanel, { trustBadge } from '$lib/components/TrustPanel.svelte';
	import ConnectionRequestCard from '$lib/components/ConnectionRequestCard.svelte';
	import MetricsPanel from '$lib/components/MetricsPanel.svelte';
	import WifiPanel from '$lib/components/WifiPanel.svelte';
	import WireGuardPanel from '$lib/components/WireGuardPanel.svelte';
	import { goto } from '$app/navigation';
	import TaskForm from '$lib/components/TaskForm.svelte';
	import TaskDetail from '$lib/components/TaskDetail.svelte';
	import ParameterTree from '$lib/components/ParameterTree.svelte';
	import { m } from '$lib/messages';
	import { formatTime, formatTimeFull } from '$lib/time';
	import { can } from '$lib/roles';
	import { isAutomatic, summary, hintCode } from '$lib/tasksummary';

	const id = $derived(page.params.id ?? '');
	type Tab =
		| 'parameters'
		| 'tasks'
		| 'events'
		| 'wifi'
		| 'metrics'
		| 'backups'
		| 'certificates'
		| 'wireguard';
	let tab = $state<Tab>(page.url.searchParams.get('task') ? 'tasks' : 'parameters');
	let device = $state<Device | null>(null);
	let params = $state<Parameter[]>([]);
	let tasks = $state<Task[]>([]);
	// Certificates: USP Agents only. WireGuard: operator+ (= navigation).
	const tabs = $derived<Tab[]>([
		'parameters',
		'tasks',
		'events',
		'wifi',
		'metrics',
		'backups',
		...(device?.protocol === 'usp' ? (['certificates'] as const) : []),
		...(can('operator') ? (['wireguard'] as const) : [])
	]);
	// `?task=<id>` -> open details of that task.
	let openTask = $state<string | null>(page.url.searchParams.get('task'));
	let events = $state<DeviceEvent[]>([]);
	let error = $state<unknown>(null);
	// Failed refresh with a device on screen: shown as a strip, page stays mounted
	// so a half-filled task form and unsent parameter edits survive.
	let staleError = $state<unknown>(null);
	let lastGood = $state<Date | null>(null);
	let notice = $state('');
	// Tasks and events come with limit=200 (api.ts); a full page means "maybe more".
	const LIMIT = 200;
	const countLabel = (n: number) => (n >= LIMIT ? `${LIMIT}+` : String(n));
	const leafCount = $derived(params.filter((p) => !p.path.endsWith('.')).length);

	// Tasks: `tasks` = first page (5 s refresh replaces it); `older` = pages appended by
	// Load older, kept across refreshes. New tasks shift offsets -> overlap, deduped by id.
	let older = $state<Task[]>([]);
	let olderOffset = $state(LIMIT);
	let olderFull = $state<boolean | null>(null); // null = no older page fetched yet
	let olderLoading = $state(false);
	let olderError = $state<unknown>(null);
	let showAutomatic = $state(false);
	const allTasks = $derived.by(() => {
		const first = new Set(tasks.map((t) => t.id));
		return [...tasks, ...older.filter((t) => !first.has(t.id))];
	});
	const moreTasks = $derived(olderFull ?? tasks.length >= LIMIT);
	const automaticCount = $derived(allTasks.filter(isAutomatic).length);
	const shownTasks = $derived(showAutomatic ? allTasks : allTasks.filter((t) => !isAutomatic(t)));
	const hasHint = (code: number) => code in m.tasks.faultHints;

	async function loadOlder() {
		olderLoading = true;
		olderError = null;
		const forId = id;
		try {
			const page = await api.tasks(forId, olderOffset);
			// Navigated to another device meanwhile -> its state was reset; drop this page.
			if (forId !== id) return;
			const seen = new Set(allTasks.map((t) => t.id));
			older = [...older, ...page.filter((t) => !seen.has(t.id))];
			olderOffset += page.length;
			olderFull = page.length >= LIMIT;
		} catch (err) {
			if (forId === id) olderError = err;
		} finally {
			if (forId === id) olderLoading = false;
		}
	}

	const root = $derived(device?.data_model ?? 'Device');

	async function load() {
		try {
			const [d, p, t, e] = await Promise.all([
				api.device(id),
				api.parameters(id, ''),
				api.tasks(id),
				api.events(id)
			]);
			device = d;
			params = p;
			// Older pages loaded -> rows pushed out of the newest-200 window move to `older`
			// (newest first, no duplicates) instead of vanishing from the table.
			if (olderFull !== null) {
				const ids = new Set(t.map((x) => x.id));
				older = [...tasks.filter((x) => !ids.has(x.id)), ...older.filter((x) => !ids.has(x.id))];
			}
			tasks = t;
			events = e;
			error = null;
			staleError = null;
			lastGood = new Date();
		} catch (err) {
			// 404 after a good load = device deleted -> full error box, as before.
			const gone = err instanceof ApiError && err.status === 404;
			if (device && !gone) staleError = err;
			else error = err;
		}
	}

	$effect(() => {
		// Another device -> drop the older pages of the previous one.
		void id;
		older = [];
		olderOffset = LIMIT;
		olderFull = null;
		olderError = null;
		olderLoading = false;
		load();
		const timer = setInterval(load, 5000);
		return () => clearInterval(timer);
	});

	// Same serial, other protocol (one box managed over CWMP and USP = two records).
	// Keyed on the loaded device, not the 5 s refresh: derived string only changes per device.
	let twins = $state<Device[]>([]);
	// Phone: secondary header fields behind a toggle (closed).
	let moreDetails = $state(false);
	const twinKey = $derived(
		device && device.id === id && device.serial_number
			? JSON.stringify([device.id, device.serial_number, device.protocol, device.oui])
			: ''
	);
	$effect(() => {
		// Twin link navigates within this page -> drop the previous device's lookup + toggle.
		void id;
		twins = [];
		moreDetails = false;
	});
	$effect(() => {
		if (!twinKey) return;
		const [selfId, serial, protocol, oui] = JSON.parse(twinKey) as [
			string,
			string,
			string,
			string | null
		];
		const at = id;
		api
			.devices({ q: serial }, 20)
			.then(({ items }) => {
				// Navigated meanwhile -> late answer for the old device.
				if (at !== id) return;
				twins = items.filter(
					(d) =>
						d.serial_number === serial &&
						d.id !== selfId &&
						d.protocol !== protocol &&
						(!d.oui || !oui || d.oui === oui)
				);
			})
			// Lookup is a hint only -> failure shows nothing.
			.catch(() => {});
	});

	// Live events via SSE (cookie sessions only).
	$effect(() => {
		if (!id || typeof EventSource === 'undefined') return;
		const es = new EventSource(`/api/v1/stream?device_id=${id}`);
		es.addEventListener('device_event', (msg) => {
			const ev = JSON.parse((msg as MessageEvent).data) as DeviceEvent;
			if (!events.some((e) => e.id === ev.id)) events = [ev, ...events].slice(0, 200);
		});
		return () => es.close();
	});

	// USP Agents: run queued tasks now. CWMP -> Connection request card.
	async function wake() {
		try {
			notice = m.device.wakeResult((await api.wake(id)).connection_request);
		} catch (err) {
			notice = String(err);
		}
		await load();
	}

	async function setStatus(status: string) {
		if (status === 'retired' && !confirm(m.device.confirmRetire)) return;
		if (status === 'quarantined' && !confirm(m.device.confirmQuarantine)) return;
		try {
			device = await api.setStatus(id, status);
		} catch (err) {
			notice = err instanceof Error ? err.message : String(err);
		}
	}

	async function replace() {
		const who = prompt(m.device.replacePrompt)?.trim();
		if (!who) return;
		try {
			const found = (await api.devices({ q: who }, 50)).items;
			// One serial can be a CWMP and a USP record -> same protocol as this device first.
			const matches = found.filter((d) => d.serial_number === who || d.endpoint_id === who);
			const target = matches.find((d) => d.protocol === device?.protocol) ?? matches[0];
			if (!target) {
				notice = m.device.replaceNotFound(who);
				return;
			}
			const label = target.serial_number === who ? who : (target.endpoint_id ?? who);
			if (
				!confirm(
					m.device.confirmReplace(label, target.protocol.toUpperCase(), target.model_name || '-')
				)
			)
				return;
			notice = m.device.replaced((await api.replaceDevice(id, target.id)).tasks.length);
			await load();
		} catch (err) {
			notice = err instanceof Error ? err.message : String(err);
		}
	}

	async function remove() {
		if (!confirm(m.device.confirmDelete)) return;
		try {
			await api.deleteDevice(id);
			await goto('/');
		} catch (err) {
			notice = err instanceof Error ? err.message : String(err);
		}
	}

	async function cancel(taskId: string) {
		try {
			await api.cancelTask(taskId);
			await load();
		} catch (err) {
			notice = err instanceof Error ? err.message : String(err);
		}
	}

	const stateColor: Record<string, string> = {
		pending: 'bg-amber-100 text-amber-800',
		running: 'bg-sky-100 text-sky-800',
		succeeded: 'bg-emerald-100 text-emerald-800',
		failed: 'bg-red-100 text-red-800',
		cancelled: 'bg-slate-200 text-slate-700',
		expired: 'bg-slate-200 text-slate-700'
	};

	// Header: `2026-12-04 15:12 (3m ago)`; null -> `never` text only.
	const stamp = (iso: string | null | undefined, never = '—') =>
		iso ? `${formatTime(iso, never)} (${ago(iso)})` : never;
</script>

<a href="/" class="text-sm text-teal-800 hover:underline">← {m.common.back}</a>

{#if error}
	<div class="mt-4"><ErrorBox {error} onretry={load} /></div>
{:else if !device}
	<p class="mt-4 text-slate-500">{m.common.loading}</p>
{:else}
	<section class="mt-3 rounded-md border border-slate-200 bg-white p-4">
		<div class="flex flex-wrap items-start gap-4">
			<div class="min-w-0">
				<h1 class="font-mono text-xl font-semibold break-all md:break-normal">
					{device.serial_number ?? device.endpoint_id}
					<!-- USP Controller trust; absent until the first USP connect that reads it. -->
					{#if device.protocol === 'usp' && device.attributes?.usp_trust}<span
							class="ml-1 rounded px-2 py-0.5 align-middle font-sans text-xs font-normal {trustBadge[
								device.attributes.usp_trust
							] ?? trustBadge.unknown}"
							>{m.trust.states[device.attributes.usp_trust] ?? m.trust.states.unknown}</span
						>{/if}
				</h1>
				<p class="text-sm text-slate-600">
					{device.manufacturer ?? ''}
					{device.model_name ?? device.product_class}
				</p>
				{#each twins as t (t.id)}
					<a href="/devices/{t.id}" class="block text-sm text-teal-800 hover:underline"
						>{m.device.twin(t.protocol.toUpperCase())}</a
					>
				{/each}
			</div>
			<div class="flex flex-wrap items-center gap-2 md:ml-auto">
				<!-- Colour = contact state; lifecycle status neutral (green "active" read as online).
				     Quarantined stays amber: it blocks work. Retired -> no contact badge. -->
				{#if device.contact && device.status !== 'retired'}<span
						class="rounded px-2 py-0.5 text-xs {contactBadgeClass[device.contact]}"
						title={m.contact.title(formatTimeFull(device.last_contact_at, m.common.never))}
						>{m.contact.states[device.contact]}</span
					>{/if}
				<span
					class="rounded px-2 py-0.5 text-xs {device.status === 'quarantined'
						? 'bg-amber-100 text-amber-800'
						: 'border border-slate-300 text-slate-700'}">{device.status}</span
				>
				<!-- Writes: operator+, Delete: admin (server refuses others with 403). -->
				{#if can('operator')}
					{#each ['active', 'quarantined', 'retired'].filter((st) => st !== device?.status) as st (st)}
						<button
							onclick={() => setStatus(st)}
							class="rounded border border-slate-300 px-3 py-2.5 text-sm hover:bg-slate-100 md:px-2 md:py-1 md:text-xs"
							>{m.device.setStatus[st]}</button
						>
					{/each}
				{/if}
				{#if device.status === 'active' && can('operator')}
					<button
						onclick={replace}
						class="rounded border border-slate-300 px-3 py-2.5 text-sm hover:bg-slate-100 md:px-2 md:py-1 md:text-xs"
						>{m.device.replace}</button
					>
				{:else if device.status === 'retired' && can('admin')}
					<button
						onclick={remove}
						class="rounded border border-red-300 px-3 py-2.5 text-sm text-red-700 hover:bg-red-50 md:px-2 md:py-1 md:text-xs"
						>{m.device.delete}</button
					>
				{/if}
				{#if device.protocol === 'usp' && can('operator')}
					<button
						onclick={wake}
						class="rounded border border-slate-300 px-3 py-2.5 text-sm hover:bg-slate-100 md:py-1.5"
						>{m.device.wakeUsp}</button
					>
				{/if}
			</div>
		</div>
		<dl class="mt-4 grid grid-cols-2 gap-x-6 gap-y-2 text-sm md:grid-cols-4">
			{#if device.endpoint_id}
				<div class="col-span-2">
					<dt class="text-slate-500">{m.device.endpointId}</dt>
					<dd class="font-mono break-all">{device.endpoint_id}</dd>
				</div>
			{/if}
			<!-- Phone: OUI, data model, last boot, first seen behind More details. -->
			<div class={moreDetails ? '' : 'hidden md:block'}>
				<dt class="text-slate-500">{m.devices.oui}</dt>
				<dd class="font-mono">{device.oui}</dd>
			</div>
			<div>
				<dt class="text-slate-500">{m.devices.software}</dt>
				<dd class="font-mono">{device.software_version ?? m.common.none}</dd>
			</div>
			<div class={moreDetails ? '' : 'hidden md:block'}>
				<dt class="text-slate-500">{m.device.dataModel}</dt>
				<dd>{device.data_model ?? m.common.none}</dd>
			</div>
			<div>
				<dt class="text-slate-500">{m.devices.address}</dt>
				<dd class="font-mono break-all md:break-normal">
					{device.last_remote_addr ?? m.common.none}
				</dd>
			</div>
			<div>
				<dt class="text-slate-500">{m.devices.lastContact}</dt>
				<dd title={formatTimeFull(device.last_contact_at, m.common.never)}>
					{stamp(device.last_contact_at, m.common.never)}
				</dd>
			</div>
			<div class={moreDetails ? '' : 'hidden md:block'}>
				<dt class="text-slate-500">{m.device.lastBoot}</dt>
				<dd title={formatTimeFull(device.last_boot_at, m.common.never)}>
					{stamp(device.last_boot_at, m.common.never)}
				</dd>
			</div>
			<div class={moreDetails ? '' : 'hidden md:block'}>
				<dt class="text-slate-500">{m.device.firstSeen}</dt>
				<dd title={formatTimeFull(device.first_seen_at)}>{stamp(device.first_seen_at)}</dd>
			</div>
		</dl>
		<button
			type="button"
			onclick={() => (moreDetails = !moreDetails)}
			aria-expanded={moreDetails}
			class="mt-1 py-2 text-sm text-teal-800 hover:underline md:hidden"
			>{moreDetails ? m.device.lessDetails : m.device.moreDetails}</button
		>
		<DeviceLabels {device} onsaved={(d) => (device = d)} />
		{#if notice}<p class="mt-3 rounded bg-slate-100 px-3 py-2 text-sm">{notice}</p>{/if}
	</section>

	{#if device.protocol === 'cwmp'}
		<ConnectionRequestCard {device} {params} onchanged={load} />
	{/if}

	{#if staleError}
		<div class="mt-4">
			<ErrorBox error={staleError} onretry={load} />
			{#if lastGood}<p class="mt-1 text-sm text-slate-600">
					{m.device.staleSince(formatTimeFull(lastGood))}
				</p>{/if}
		</div>
	{/if}

	<!-- Phone: tabs scroll sideways in their row -> page width stays. -->
	<div
		class="mt-4 flex gap-1 overflow-x-auto border-b border-slate-200 md:overflow-visible"
		role="tablist"
	>
		{#each tabs as t (t)}
			<button
				role="tab"
				aria-selected={tab === t}
				onclick={(e) => {
					tab = t;
					e.currentTarget.scrollIntoView({ inline: 'nearest', block: 'nearest' });
				}}
				class="shrink-0 border-b-2 px-4 py-2 text-sm whitespace-nowrap md:-mb-px {tab === t
					? 'border-teal-700 font-medium text-teal-800'
					: 'border-transparent text-slate-600 hover:text-slate-900'}"
			>
				{m.device.tabs[t]}
				<span class="ml-1 text-xs text-slate-400"
					>{t === 'parameters'
						? leafCount
						: t === 'tasks'
							? `${allTasks.length}${moreTasks ? '+' : ''}`
							: t === 'events'
								? countLabel(events.length)
								: ''}</span
				>
			</button>
		{/each}
	</div>

	{#if tab === 'parameters'}
		<ParameterTree deviceId={id} protocol={device.protocol} {params} onchanged={load} />
	{:else if tab === 'tasks'}
		{#if can('operator')}
			<h2 class="mt-4 mb-2 text-sm font-medium text-slate-700">{m.tasks.create}</h2>
			<TaskForm
				deviceId={id}
				{root}
				protocol={device.protocol}
				{params}
				oncreated={(msg) => {
					notice = msg;
					load();
				}}
			/>
		{/if}
		{#if automaticCount > 0}
			<p class="mt-4 text-sm text-slate-500">
				{showAutomatic
					? m.tasks.automaticShown(automaticCount)
					: m.tasks.automaticHidden(automaticCount)} ·
				<button
					onclick={() => (showAutomatic = !showAutomatic)}
					class="py-2 text-teal-800 hover:underline md:py-0"
					>{showAutomatic ? m.tasks.hideAutomatic : m.tasks.showAutomatic}</button
				>
			</p>
		{/if}
		{#if shownTasks.length === 0}
			<p class="mt-4 text-slate-500">{m.tasks.empty}</p>
		{:else}
			<div class="mt-4 overflow-x-auto rounded-md border border-slate-200 bg-white">
				<table class="stack min-w-full text-sm">
					<thead class="bg-slate-100 text-left text-slate-600">
						<tr
							><th class="px-3 py-2">{m.tasks.kind}</th><th class="px-3 py-2">{m.tasks.state}</th
							><th class="px-3 py-2">{m.tasks.attempts}</th><th class="px-3 py-2"
								>{m.tasks.result}</th
							><th class="px-3 py-2">{m.tasks.created}</th><th></th></tr
						>
					</thead>
					<tbody>
						{#each shownTasks as t (t.id)}
							<tr class="border-t border-slate-100 align-top">
								<td class="px-3 py-2"
									><div class="min-w-0">
										{m.tasks.kinds[t.kind] ?? t.kind}
										{#if t.job_id}<a
												href="/jobs/{t.job_id}"
												class="ml-1 text-xs text-teal-800 hover:underline">{m.tasks.viaJob}</a
											>{:else if t.created_by && t.created_by !== 'api'}<span
												class="ml-1 text-xs text-slate-400">{t.created_by}</span
											>{/if}
										<div
											class="line-clamp-3 font-mono text-xs break-all text-slate-500 md:line-clamp-none md:break-normal"
										>
											{JSON.stringify(t.payload)}
										</div>
									</div></td
								>
								<td class="px-3 py-2" data-label={m.tasks.state}
									><span class="rounded px-2 py-0.5 text-xs {stateColor[t.state] ?? ''}"
										>{t.state}</span
									></td
								>
								<td class="px-3 py-2" data-label={m.tasks.attempts}
									>{t.attempts}/{t.max_attempts}</td
								>
								<td class="max-w-sm px-3 py-2" data-label={m.tasks.result}
									>{#if t.error || t.result}{@const hint = hintCode(t.error, hasHint)}
										<div class="min-w-0">
											<div
												class="line-clamp-2 font-mono text-xs break-words {t.error
													? 'text-red-800'
													: ''}"
												title={t.error ?? JSON.stringify(t.result)}
											>
												{summary(t)}
											</div>
											{#if hint !== null}<div class="mt-0.5 text-xs text-slate-500">
													{m.tasks.faultHints[hint]}
												</div>{/if}
										</div>{/if}</td
								>
								<td
									class="px-3 py-2 text-slate-500"
									title={formatTimeFull(t.created_at)}
									data-label={m.tasks.created}>{ago(t.created_at)}</td
								>
								<td class="px-3 py-2 whitespace-nowrap"
									><button
										onclick={() => (openTask = openTask === t.id ? null : t.id)}
										class="py-2 text-xs text-teal-800 hover:underline md:py-0"
										>{openTask === t.id ? m.tasks.hide : m.tasks.details}</button
									>{#if t.state === 'pending' && can('operator')}<button
											onclick={() => cancel(t.id)}
											class="ml-3 py-2 text-xs text-red-700 hover:underline md:py-0"
											>{m.tasks.cancel}</button
										>{/if}</td
								>
							</tr>
							{#if openTask === t.id}
								<tr class="bg-slate-50/50">
									<td colspan="6" class="px-3 py-3"
										><div class="min-w-0 flex-1"><TaskDetail task={t} /></div></td
									>
								</tr>
							{/if}
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
		{#if moreTasks && allTasks.length > 0}
			<div class="mt-2">
				<button
					onclick={loadOlder}
					disabled={olderLoading}
					class="rounded border border-slate-300 px-3 py-2 text-sm text-slate-700 hover:bg-slate-50 disabled:opacity-50 md:py-1"
					>{m.tasks.loadOlder}</button
				>
			</div>
		{/if}
		{#if olderError}<div class="mt-2"><ErrorBox error={olderError} onretry={loadOlder} /></div>{/if}
	{:else if tab === 'wifi'}
		<WifiPanel deviceId={id} {root} />
	{:else if tab === 'backups'}
		<BackupsPanel deviceId={id} />
	{:else if tab === 'certificates'}
		<CertificatesPanel deviceId={id} />
		<TrustPanel {device} onchanged={load} />
	{:else if tab === 'metrics'}
		<MetricsPanel deviceId={id} />
	{:else if tab === 'wireguard'}
		<WireGuardPanel deviceId={id} />
	{:else if events.length === 0}
		<p class="mt-3 text-slate-500">{m.events.empty}</p>
	{:else}
		<div class="mt-3 overflow-x-auto rounded-md border border-slate-200 bg-white">
			<table class="stack min-w-full text-sm">
				<thead class="bg-slate-100 text-left text-slate-600"
					><tr
						><th class="px-3 py-2">{m.events.when}</th><th class="px-3 py-2">{m.events.kind}</th><th
							class="px-3 py-2">{m.events.detail}</th
						></tr
					></thead
				>
				<tbody>
					{#each events as e (e.id)}
						<tr class="border-t border-slate-100 align-top">
							<td
								class="px-3 py-2 text-slate-500"
								title={formatTimeFull(e.occurred_at)}
								data-label={m.events.when}>{ago(e.occurred_at)}</td
							>
							<td class="px-3 py-2" data-label={m.events.kind}>{e.kind}</td>
							<td class="px-3 py-2 font-mono text-xs" data-label={m.events.detail}>
								{#if e.kind === 'script'}
									<div class="min-w-0 font-sans">
										<ScriptTrace trace={e.detail as unknown as ScriptTraceData} />
									</div>
								{:else}
									{JSON.stringify(e.detail)}
								{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
		{#if events.length >= LIMIT}<p class="mt-2 text-sm text-slate-500">
				{m.device.latestOnly(LIMIT)}
			</p>{/if}
	{/if}
{/if}
