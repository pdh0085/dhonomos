<script lang="ts">
	import { goto } from '$app/navigation';
	import { api, type Device, type DeviceFilter, type StoredFile } from '$lib/api';
	import JobReview, { type JobPolicy, type ReviewLine } from '$lib/components/JobReview.svelte';
	import { m } from '$lib/messages';
	import { can } from '$lib/roles';
	import { session } from '$lib/session.svelte';
	import { isSecret } from '$lib/secrets';

	let name = $state('');
	let protocol = $state('');
	let oui = $state('');
	let productClass = $state('');
	let versions = $state('');
	let tags = $state('');
	let expression = $state('');
	let attributes = $state('');

	const kinds = [
		'reboot',
		'download',
		'set_parameter_values',
		'get_parameter_values',
		'factory_reset',
		'operate',
		'schedule_download',
		'install_du'
	];
	// No default: an operator must pick what runs on the fleet.
	let kind = $state('');
	let fileId = $state('');
	let files = $state<StoredFile[]>([]);
	let param = $state('');
	let value = $state('');
	let type = $state('string');
	let secret = $state(false);
	let path = $state('Device.DeviceInfo.');
	let command = $state('');
	let inputs = $state('');
	// schedule_download: 1 window, minutes from dispatch.
	let winStart = $state(0);
	let winEnd = $state(60);
	let mode = $state('1 At Any Time');
	let userMessage = $state('');
	// install_du
	let duSource = $state<'stored' | 'external'>('stored');
	let duUrl = $state('');
	let duUuid = $state('');
	let duEnv = $state('');

	let canary = $state(true);
	let maxInFlight = $state(200);
	let batchSize = $state(100);
	let abortRate = $state<number | null>(10);
	let gateRate = $state<number | null>(95);
	let autoAdvance = $state(true);
	let verifyVersion = $state('');
	let verifyMinutes = $state(30);
	let expiryHours = $state(24);
	let windowStart = $state('');
	let windowEnd = $state('');
	// IANA zone, default = browser's; server applies DST per day (T137).
	const browserZone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
	let timeZone = $state(browserZone);
	// Empty target = every active device -> must be ticked explicitly.
	let allActive = $state(false);

	let preview = $state<{ count: number; sample: Device[] } | null>(null);
	let error = $state('');
	let busy = $state(false);
	let form = $state<HTMLFormElement | null>(null);
	let review = $state<{
		target: DeviceFilter;
		policy: JobPolicy;
		taskLabel: string;
		taskLines: ReviewLine[];
		targetLines: string[];
	} | null>(null);

	const needsFile = $derived(
		kind === 'download' ||
			kind === 'schedule_download' ||
			(kind === 'install_du' && duSource === 'stored')
	);

	// No auto-pick of the first file: the operator chooses.
	$effect(() => {
		if (needsFile && files.length === 0) {
			api
				.files()
				.then((f) => (files = f))
				.catch(() => (files = []));
		}
	});

	// Secret-looking name -> tick; user may untick afterwards.
	$effect(() => {
		if (isSecret(param)) secret = true;
	});

	// Wall clock of `zone` at `at`; en-US + h23 -> plain numbers in parts.
	function wallClock(zone: string, at: Date) {
		const parts = new Intl.DateTimeFormat('en-US', {
			timeZone: zone,
			hourCycle: 'h23',
			year: 'numeric',
			month: '2-digit',
			day: '2-digit',
			hour: '2-digit',
			minute: '2-digit'
		}).formatToParts(at);
		const get = (t: string) => Number(parts.find((x) => x.type === t)?.value ?? 0);
		// Some engines print midnight as 24 even with h23.
		return {
			y: get('year'),
			mo: get('month'),
			d: get('day'),
			h: get('hour') % 24,
			mi: get('minute')
		};
	}

	// Minutes east of UTC right now: zone wall clock read as UTC minus the instant.
	function zoneOffset(zone: string, at: Date): number {
		const c = wallClock(zone, at);
		const minute = Math.floor(at.getTime() / 60000) * 60000;
		return Math.round((Date.UTC(c.y, c.mo - 1, c.d, c.h, c.mi) - minute) / 60000);
	}

	// Intl list when the engine has it; else browser zone + UTC. Browser zone may be an alias
	// missing from the canonical list -> added.
	const zones = (() => {
		const intl = Intl as unknown as { supportedValuesOf?: (k: string) => string[] };
		let names: string[] = [];
		try {
			names = intl.supportedValuesOf?.('timeZone') ?? [];
		} catch {
			names = [];
		}
		const set = new Set([...names, browserZone, 'UTC']);
		const now = new Date();
		return [...set].sort().map((z) => {
			let label = z;
			try {
				label = m.jobs.zoneOption(z, m.jobs.offset(zoneOffset(z, now)));
			} catch {
				// Zone unknown to this engine -> name only.
			}
			return { zone: z, label };
		});
	})();

	const HHMM = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;
	const toMin = (t: string) => Number(t.slice(0, 2)) * 60 + Number(t.slice(3));

	// Current or next window in the chosen zone. end < start = crosses midnight -> before end
	// means it opened yesterday. Equal times = empty (server) -> no line.
	const nextWindow = $derived.by(() => {
		const s = windowStart.trim();
		const e = windowEnd.trim();
		if (!HHMM.test(s) || !HHMM.test(e) || s === e) return '';
		let c;
		try {
			c = wallClock(timeZone, new Date());
		} catch {
			return '';
		}
		const now = c.h * 60 + c.mi;
		const a = toMin(s);
		const b = toMin(e);
		const shift = a < b ? (now < b ? 0 : 1) : now < b ? -1 : 0;
		const date = new Date(Date.UTC(c.y, c.mo - 1, c.d + shift)).toISOString().slice(0, 10);
		return m.jobs.nextWindow(date, s, e, timeZone);
	});

	const list = (s: string) =>
		s
			.split(',')
			.map((x) => x.trim())
			.filter(Boolean);

	function target(): DeviceFilter {
		const t: DeviceFilter = {};
		if (protocol) t.protocol = protocol;
		if (oui.trim()) t.oui = oui.trim();
		if (productClass.trim()) t.product_class = productClass.trim();
		if (list(versions).length) t.software_version = list(versions);
		if (list(tags).length) t.tags = list(tags);
		// `key=value, key=value`
		const attrs = Object.fromEntries(
			list(attributes)
				.map((kv) => kv.split('='))
				.filter((p) => p.length === 2 && p[0].trim())
				.map(([k, v]) => [k.trim(), v.trim()])
		);
		if (Object.keys(attrs).length) t.attributes = attrs;
		if (expression.trim()) t.expression = expression.trim();
		return t;
	}

	const targetKey = $derived(JSON.stringify(target()));
	const targetEmpty = $derived(targetKey === '{}');

	// Target changed -> old count is wrong.
	$effect(() => {
		void targetKey;
		preview = null;
	});
	// Checkbox only exists for an empty target.
	$effect(() => {
		if (!targetEmpty) allActive = false;
	});

	function targetLines(t: DeviceFilter): string[] {
		const l: string[] = [];
		if (t.protocol) l.push(`${m.devices.protocol}: ${t.protocol.toUpperCase()}`);
		if (t.oui) l.push(`${m.jobs.oui}: ${t.oui}`);
		if (t.product_class) l.push(`${m.jobs.productClass}: ${t.product_class}`);
		if (t.software_version) l.push(`${m.jobs.versions}: ${t.software_version.join(', ')}`);
		if (t.tags) l.push(`${m.jobs.tags}: ${t.tags.join(', ')}`);
		if (t.attributes)
			l.push(
				`${m.jobs.attributes}: ${Object.entries(t.attributes)
					.map(([k, v]) => `${k}=${v}`)
					.join(', ')}`
			);
		if (t.expression) l.push(`${m.jobs.expression}: ${t.expression}`);
		return l;
	}

	// Summary for the review dialog; secret value never shown.
	function taskLines(): ReviewLine[] {
		const r = m.jobs.review;
		const fileLines = (): ReviewLine[] => {
			const f = files.find((x) => x.id === fileId);
			if (!f) return [];
			const l = [{ label: r.file, value: f.name }];
			if (f.version) l.push({ label: r.version, value: f.version });
			return l;
		};
		switch (kind) {
			case 'download':
			case 'schedule_download':
				return fileLines();
			case 'install_du':
				return duSource === 'stored' ? fileLines() : [{ label: m.tasks.fields.url, value: duUrl }];
			case 'set_parameter_values':
				return [
					{ label: r.parameter, value: param },
					{ label: r.type, value: type },
					{ label: r.value, value: secret ? r.masked : value }
				];
			case 'get_parameter_values':
				return [{ label: r.path, value: path }];
			case 'operate':
				return [{ label: r.command, value: command }];
			default:
				return [];
		}
	}

	function task() {
		switch (kind) {
			case 'download':
				return { kind, payload: { file_id: fileId } };
			case 'set_parameter_values':
				return {
					kind,
					payload: {
						values: [
							secret ? { name: param, value, type, secret: true } : { name: param, value, type }
						]
					}
				};
			case 'get_parameter_values':
				return { kind, payload: { names: [path] } };
			case 'schedule_download': {
				// Server: start/end = s from now, last end <= 72000.
				const w: Record<string, unknown> = { start: winStart * 60, end: winEnd * 60, mode };
				if (userMessage.trim()) w.user_message = userMessage.trim();
				return { kind, payload: { file_id: fileId, time_windows: [w] } };
			}
			case 'install_du': {
				const p: Record<string, unknown> =
					duSource === 'stored' ? { file_id: fileId } : { url: duUrl };
				if (duUuid.trim()) p.uuid = duUuid.trim();
				if (duEnv.trim()) p.execution_env = duEnv.trim();
				return { kind, payload: p };
			}
			case 'operate':
				return {
					kind,
					payload: {
						command,
						input: Object.fromEntries(
							inputs
								.split('\n')
								.map((l) => l.split('='))
								.filter((p) => p.length === 2 && p[0].trim())
								.map(([k, v]) => [k.trim(), v.trim()])
						)
					}
				};
			default:
				return { kind };
		}
	}

	function policy(): JobPolicy {
		const p: JobPolicy = {
			stages: canary ? [1, 10, 100] : [100],
			max_in_flight: maxInFlight,
			batch_size: batchSize,
			auto_advance: autoAdvance,
			task: { max_attempts: 2, expires_in_seconds: Math.round(expiryHours * 3600) }
		};
		if (abortRate !== null) p.abort_failure_rate = abortRate;
		if (gateRate !== null) p.gate_success_rate = gateRate;
		if (verifyVersion.trim())
			p.verify = { software_version: verifyVersion.trim(), within_seconds: verifyMinutes * 60 };
		if (windowStart.trim() && windowEnd.trim())
			p.window = {
				start: windowStart.trim(),
				end: windowEnd.trim(),
				time_zone: timeZone
			};
		return p;
	}

	async function runPreview() {
		error = '';
		const key = targetKey;
		try {
			const p = await api.previewJob(target());
			// Target edited while counting -> drop.
			if (key === targetKey) preview = p;
		} catch (e) {
			error = e instanceof Error ? e.message : String(e);
		}
	}

	// Checks beyond the native `required` ones; message or ''.
	function invalid(): string {
		if (needsFile && !fileId) return m.jobs.chooseFile;
		if (kind === 'schedule_download' && !(winStart >= 0 && winStart < winEnd && winEnd <= 1200))
			return m.tasks.fields.windowInvalid;
		if (!windowStart.trim() !== !windowEnd.trim()) return m.jobs.windowBoth;
		// Server treats start == end as an empty window -> job would never dispatch.
		if (windowStart.trim() && windowStart.trim() === windowEnd.trim()) return m.jobs.windowSame;
		return '';
	}

	function openReview() {
		error = invalid();
		if (error) return;
		if (targetEmpty && !allActive) {
			error = m.jobs.targetRequired;
			return;
		}
		const t = target();
		review = {
			target: t,
			policy: policy(),
			taskLabel: m.tasks.kinds[kind] ?? kind,
			taskLines: taskLines(),
			targetLines: targetLines(t)
		};
	}

	// Called from the dialog; errors propagate so the dialog shows them.
	async function create(start: boolean) {
		const job = await api.createJob({
			name,
			target: target(),
			task: task(),
			policy: policy(),
			start
		});
		await goto(`/jobs/${job.id}`);
	}

	async function saveDraft() {
		if (form && !form.reportValidity()) return;
		error = invalid();
		if (error) return;
		// Draft with `{}` = all active devices once started -> same explicit tick.
		if (targetEmpty && !allActive) {
			error = m.jobs.targetRequired;
			return;
		}
		await submit(false);
	}

	async function submit(start: boolean) {
		busy = true;
		error = '';
		try {
			const job = await api.createJob({
				name,
				target: target(),
				task: task(),
				policy: policy(),
				start
			});
			await goto(`/jobs/${job.id}`);
		} catch (e) {
			error = e instanceof Error ? e.message : String(e);
		} finally {
			busy = false;
		}
	}

	const input = 'w-full rounded border-slate-300 text-sm';
	const label = 'mb-1 block text-slate-600';
</script>

<a href="/jobs" class="text-sm text-teal-800 hover:underline">← {m.jobs.back}</a>
<h1 class="mt-2 text-xl font-semibold">{m.jobs.create}</h1>

<!-- Viewer: server refuses job POSTs -> note instead of the form. Nothing while the role is unknown. -->
{#if can('operator')}
	<!-- Enter in a one-line field does not submit; textareas keep Enter. Keydown on the form
	     only catches what bubbles from its fields. -->
	<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
	<form
		bind:this={form}
		class="mt-4 grid gap-4"
		onkeydown={(e) => {
			if (e.key === 'Enter' && e.target instanceof HTMLInputElement) e.preventDefault();
		}}
		onsubmit={(e) => {
			e.preventDefault();
			openReview();
		}}
	>
		<label class="text-sm">
			<span class={label}>{m.jobs.name}</span>
			<input bind:value={name} required class={input} />
		</label>

		<fieldset class="rounded-md border border-slate-200 bg-white p-4">
			<legend class="px-1 text-sm font-medium">{m.jobs.target}</legend>
			<div class="grid gap-3 md:grid-cols-5">
				<label class="text-sm">
					<span class={label}>{m.devices.protocol}</span>
					<select bind:value={protocol} class={input}>
						<option value="">{m.jobs.anyProtocol}</option>
						<option value="cwmp">CWMP</option>
						<option value="usp">USP</option>
					</select>
				</label>
				<label class="text-sm"
					><span class={label}>{m.jobs.oui}</span><input bind:value={oui} class={input} /></label
				>
				<label class="text-sm"
					><span class={label}>{m.jobs.productClass}</span><input
						bind:value={productClass}
						class={input}
					/></label
				>
				<label class="text-sm"
					><span class={label}>{m.jobs.versions}</span><input
						bind:value={versions}
						class={input}
					/></label
				>
				<label class="text-sm"
					><span class={label}>{m.jobs.tags}</span><input bind:value={tags} class={input} /></label
				>
				<label class="text-sm"
					><span class={label}>{m.jobs.attributes}</span><input
						bind:value={attributes}
						placeholder="plan=gold"
						class="{input} font-mono"
					/></label
				>
				<label class="text-sm md:col-span-3"
					><span class={label}>{m.jobs.expression}</span><input
						bind:value={expression}
						class="{input} font-mono"
					/><span class="text-xs text-slate-500">{m.jobs.expressionHint}</span></label
				>
			</div>
			{#if targetEmpty}
				<label class="mt-3 flex items-center gap-2 text-sm font-medium"
					><input type="checkbox" bind:checked={allActive} />{m.jobs.allActive}</label
				>
			{/if}
			<div class="mt-3 flex flex-wrap items-center gap-3 md:flex-nowrap">
				<button
					type="button"
					onclick={runPreview}
					class="rounded border border-slate-300 px-3 py-2.5 text-sm hover:bg-slate-100 md:py-1.5"
					>{m.jobs.preview}</button
				>
				{#if preview}
					<span class="text-sm font-medium">{m.jobs.matches(preview.count)}</span>
					<span class="w-full truncate font-mono text-xs text-slate-500 md:w-auto"
						>{preview.sample
							.slice(0, 8)
							.map((d) => d.serial_number ?? d.endpoint_id)
							.join(', ')}</span
					>
				{/if}
			</div>
		</fieldset>

		<fieldset class="rounded-md border border-slate-200 bg-white p-4">
			<legend class="px-1 text-sm font-medium">{m.jobs.task}</legend>
			<div class="grid gap-3 md:grid-cols-4">
				<label class="text-sm">
					<span class={label}>{m.tasks.kind}</span>
					<select bind:value={kind} required class={input}>
						<option value="" disabled>{m.jobs.chooseTask}</option>
						{#each kinds as k (k)}<option value={k}>{m.tasks.kinds[k]}</option>{/each}
					</select>
				</label>
				{#if kind === 'install_du'}
					<label class="text-sm">
						<span class={label}>{m.tasks.fields.source}</span>
						<select bind:value={duSource} class={input}>
							<option value="stored">{m.tasks.fields.stored}</option>
							<option value="external">{m.tasks.fields.external}</option>
						</select>
					</label>
				{/if}
				{#if kind === 'download' || kind === 'schedule_download' || (kind === 'install_du' && duSource === 'stored')}
					<label class="text-sm {kind === 'install_du' ? 'md:col-span-2' : 'md:col-span-3'}">
						<span class={label}>{m.tasks.fields.file}</span>
						{#if files.length === 0}
							<p class="py-2 text-slate-500">{m.tasks.fields.noFiles}</p>
						{:else}
							<select bind:value={fileId} required class={input}>
								<option value="" disabled>{m.jobs.chooseFile}</option>
								{#each files as f (f.id)}
									<option value={f.id}>{f.name}{f.version ? ` (${f.version})` : ''}</option>
								{/each}
							</select>
						{/if}
					</label>
				{/if}
				{#if kind === 'schedule_download'}
					<label class="text-sm">
						<span class={label}>{m.tasks.fields.windowStart}</span>
						<input bind:value={winStart} type="number" min="0" max="1199" required class={input} />
					</label>
					<label class="text-sm">
						<span class={label}>{m.tasks.fields.windowEnd}</span>
						<input bind:value={winEnd} type="number" min="1" max="1200" required class={input} />
					</label>
					<label class="text-sm">
						<span class={label}>{m.tasks.fields.mode}</span>
						<select bind:value={mode} class={input}>
							{#each Object.keys(m.tasks.fields.modes) as v (v)}
								<option value={v}>{m.tasks.fields.modes[v]}</option>
							{/each}
						</select>
					</label>
					<label class="text-sm">
						<span class={label}>{m.tasks.fields.userMessage}</span>
						<input bind:value={userMessage} class={input} />
					</label>
				{:else if kind === 'install_du'}
					{#if duSource === 'external'}
						<label class="text-sm md:col-span-2">
							<span class={label}>{m.tasks.fields.url}</span>
							<input bind:value={duUrl} required type="url" class="{input} font-mono" />
						</label>
					{/if}
					<label class="text-sm md:col-span-2">
						<span class={label}>{m.tasks.fields.uuidOptional}</span>
						<input bind:value={duUuid} class="{input} font-mono" />
					</label>
					<label class="text-sm md:col-span-2">
						<span class={label}>{m.tasks.fields.executionEnv}</span>
						<input bind:value={duEnv} class="{input} font-mono" />
					</label>
				{:else if kind === 'set_parameter_values'}
					<label class="text-sm"
						><span class={label}>{m.tasks.fields.name}</span><input
							bind:value={param}
							required
							class="{input} font-mono"
						/></label
					>
					<label class="text-sm">
						<span class={label}>{m.tasks.fields.value}</span>
						<input
							bind:value
							type={secret ? 'password' : 'text'}
							autocomplete="off"
							class={input}
						/>
						<span
							class="mt-1 flex items-center gap-1 text-xs text-slate-600"
							title={m.tasks.fields.secretHint}
						>
							<input type="checkbox" bind:checked={secret} />
							{m.tasks.fields.secret}
						</span>
					</label>
					<label class="text-sm">
						<span class={label}>{m.tasks.fields.type}</span>
						<select bind:value={type} class={input}>
							{#each ['string', 'boolean', 'unsignedInt', 'int', 'unsignedLong', 'long', 'dateTime', 'base64', 'hexBinary'] as t (t)}
								<option>{t}</option>
							{/each}
						</select>
					</label>
				{:else if kind === 'get_parameter_values'}
					<label class="text-sm md:col-span-3"
						><span class={label}>{m.tasks.fields.path}</span><input
							bind:value={path}
							required
							class="{input} font-mono"
						/></label
					>
				{:else if kind === 'operate'}
					<label class="text-sm md:col-span-2"
						><span class={label}>{m.tasks.fields.command}</span><input
							bind:value={command}
							required
							pattern=".*\(\)$"
							class="{input} font-mono"
						/></label
					>
					<label class="text-sm"
						><span class={label}>{m.tasks.fields.inputs} (name=value)</span><textarea
							bind:value={inputs}
							rows="2"
							class="{input} font-mono"
						></textarea></label
					>
				{/if}
			</div>
		</fieldset>

		<fieldset class="rounded-md border border-slate-200 bg-white p-4">
			<legend class="px-1 text-sm font-medium">{m.jobs.policy}</legend>
			<div class="grid gap-3 md:grid-cols-4">
				<label class="text-sm">
					<span class={label}>{m.jobs.stagesLabel}</span>
					<select bind:value={canary} class={input}>
						<option value={true}>{m.jobs.canary}</option>
						<option value={false}>{m.jobs.allAtOnce}</option>
					</select>
				</label>
				<label class="text-sm"
					><span class={label}>{m.jobs.maxInFlight}</span><input
						type="number"
						min="1"
						bind:value={maxInFlight}
						class={input}
					/></label
				>
				<label class="text-sm"
					><span class={label}>{m.jobs.batchSize}</span><input
						type="number"
						min="1"
						bind:value={batchSize}
						class={input}
					/></label
				>
				<label class="text-sm"
					><span class={label}>{m.jobs.expiryHours}</span><input
						type="number"
						min="1"
						bind:value={expiryHours}
						class={input}
					/></label
				>
				<label class="text-sm"
					><span class={label}>{m.jobs.abortRate}</span><input
						type="number"
						min="0"
						max="100"
						bind:value={abortRate}
						class={input}
					/></label
				>
				<label class="text-sm"
					><span class={label}>{m.jobs.gateRate}</span><input
						type="number"
						min="0"
						max="100"
						bind:value={gateRate}
						class={input}
					/></label
				>
				<label class="flex items-center gap-2 self-end pb-2 text-sm"
					><input type="checkbox" bind:checked={autoAdvance} />{m.jobs.autoAdvance}</label
				>
				<div class="hidden md:block"></div>
				<label class="text-sm md:col-span-2"
					><span class={label}>{m.jobs.verify}</span><input
						bind:value={verifyVersion}
						class="{input} font-mono"
					/></label
				>
				<label class="text-sm"
					><span class={label}>{m.jobs.verifyMinutes}</span><input
						type="number"
						min="1"
						bind:value={verifyMinutes}
						class={input}
					/></label
				>
				<div class="hidden md:block"></div>
				<label class="text-sm"
					><span class={label}>{m.jobs.window}: {m.jobs.windowStart}</span><input
						bind:value={windowStart}
						pattern="([01][0-9]|2[0-3]):[0-5][0-9]"
						inputmode="numeric"
						autocomplete="off"
						class={input}
					/><span class="text-xs text-slate-500">{m.jobs.windowHint}</span></label
				>
				<label class="text-sm"
					><span class={label}>{m.jobs.windowEnd}</span><input
						bind:value={windowEnd}
						pattern="([01][0-9]|2[0-3]):[0-5][0-9]"
						inputmode="numeric"
						autocomplete="off"
						class={input}
					/></label
				>
				<label class="min-w-0 text-sm"
					><span class={label}>{m.jobs.timeZone}</span><select bind:value={timeZone} class={input}>
						{#each zones as z (z.zone)}<option value={z.zone}>{z.label}</option>{/each}
					</select></label
				>
				{#if nextWindow}
					<p class="text-sm break-words text-slate-600 md:col-span-full">{nextWindow}</p>
				{/if}
			</div>
		</fieldset>

		<div class="flex flex-wrap items-center gap-3 md:flex-nowrap">
			<button
				disabled={busy}
				class="rounded bg-teal-700 px-4 py-2.5 text-sm text-white hover:bg-teal-800 disabled:opacity-50 md:py-2"
				>{m.jobs.start}</button
			>
			<button
				type="button"
				disabled={busy}
				onclick={saveDraft}
				class="rounded border border-slate-300 px-4 py-2.5 text-sm hover:bg-slate-100 disabled:opacity-50 md:py-2"
				>{m.jobs.draft}</button
			>
			{#if error}<p class="text-sm text-red-700">{error}</p>{/if}
		</div>
	</form>

	<!-- Outside the form: no nested <form>. -->
	{#if review}
		<JobReview
			{...review}
			onstart={() => create(true)}
			ondraft={() => create(false)}
			oncancel={() => (review = null)}
		/>
	{/if}
{:else if session.me}
	<p class="mt-4 text-sm text-slate-600">{m.common.viewOnly}</p>
{/if}
