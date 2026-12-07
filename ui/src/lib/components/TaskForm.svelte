<script lang="ts">
	import { untrack } from 'svelte';
	import {
		api,
		bytes,
		type Parameter,
		type StoredFile,
		type SupportedCommand,
		type Task
	} from '$lib/api';
	import { m } from '$lib/messages';
	import { isSecret } from '$lib/secrets';
	import { formatTime, formatTimeFull } from '$lib/time';

	let {
		deviceId,
		root,
		protocol,
		params = [],
		oncreated
	}: {
		deviceId: string;
		root: string;
		protocol: string;
		params?: Parameter[];
		oncreated: (msg: string) => void;
	} = $props();
	const uid = $props.id();

	// Tasks per protocol driver.
	const uspKinds = [
		'get_parameter_values',
		'set_parameter_values',
		'add_object',
		'delete_object',
		'reboot',
		'factory_reset',
		'operate',
		'diagnostic',
		'install_du',
		'update_du',
		'uninstall_du'
	];
	const kinds = $derived(
		Object.keys(m.tasks.kinds).filter((k) =>
			protocol === 'usp' ? uspKinds.includes(k) : k !== 'operate'
		)
	);
	let kind = $state('get_parameter_values');
	let path = $state('');
	let name = $state('');
	let value = $state('');
	let type = $state('string');
	let secret = $state(false);
	// Secret-looking name -> tick Secret. Reads name only: an untick stays until the name changes.
	$effect(() => {
		if (isSecret(name)) secret = true;
	});
	const typeOptions = [
		'string',
		'boolean',
		'unsignedInt',
		'int',
		'unsignedLong',
		'long',
		'dateTime',
		'base64',
		'hexBinary'
	];
	// Name suggestions: writable leaves only (null = writability unknown -> kept).
	const writablePaths = $derived(
		params.filter((p) => p.writable !== false && !p.path.endsWith('.')).map((p) => p.path)
	);
	const byPath = $derived(new Map(params.map((p) => [p.path, p])));
	// Raw stored type for the hint; the select gets it with `xsd:` stripped (server does the same).
	const storedType = $derived(byPath.get(name.trim())?.type ?? null);
	// Name change -> take the stored type. Reads name only: params refresh every 5 s and
	// must not undo a Type the operator picked by hand.
	$effect(() => {
		const n = name.trim();
		const t = untrack(() => byPath.get(n)?.type);
		if (!t) return;
		const bare = t.replace(/^xsd:/, '');
		if (typeOptions.includes(bare)) type = bare;
	});
	let url = $state('');
	let fileType = $state('1 Firmware Upgrade Image');
	let source = $state<'stored' | 'external'>('stored');
	let fileId = $state('');
	let files = $state<StoredFile[]>([]);
	let command = $state('');
	let test = $state('ip_ping');
	let diagTarget = $state('');
	let diagCount = $state('');
	let args = $state<Record<string, string>>({});
	let commands = $state<(SupportedCommand & { path: string })[]>([]);
	let modelLoaded = $state(false);
	let delaySeconds = $state(60);
	let winStart = $state(0);
	let winEnd = $state(60);
	let mode = $state('1 At Any Time');
	let userMessage = $state('');
	let uuid = $state('');
	let executionEnv = $state('');
	let version = $state('');
	let username = $state('');
	let password = $state('');
	// update_du: new file is optional.
	let duSource = $state<'none' | 'stored' | 'external'>('none');
	let transfers = $state<Task[]>([]);
	let transferId = $state('');
	let transfersState = $state<'loading' | 'ready' | 'error'>('loading');
	let transfersError = $state('');

	$effect(() => {
		if (kind === 'operate' && !modelLoaded) {
			modelLoaded = true;
			api
				.supportedModel(deviceId)
				.then((sm) => {
					commands = sm.objects.flatMap((o) =>
						o.commands.map((c) => ({ ...c, path: o.path + c.name }))
					);
				})
				.catch(() => (commands = []));
		}
	});

	// Supported command matching the input ({i} = any instance number).
	const selected = $derived(
		commands.find(
			(c) =>
				new RegExp('^' + c.path.replace(/[.()]/g, '\\$&').replace(/\{i\}/g, '\\d+') + '$').test(
					command
				) || c.path === command
		)
	);
	let busy = $state(false);
	let error = $state('');

	$effect(() => {
		if (!path) path = `${root}.DeviceInfo.`;
	});

	// Waiting transfer = running + non-null result (sent, wait for TransferComplete).
	const transferKinds = ['download', 'schedule_download', 'upload'];
	$effect(() => {
		if (kind !== 'cancel_transfer') return;
		// Reload on each pick -> list stays fresh.
		transfersState = 'loading';
		api
			.tasks(deviceId)
			.then((ts) => {
				transfers = ts.filter(
					(t) => transferKinds.includes(t.kind) && t.state === 'running' && t.result != null
				);
				transferId = transfers[0]?.id ?? '';
				transfersState = 'ready';
			})
			.catch((err) => {
				transfers = [];
				transferId = '';
				transfersError = err instanceof Error ? err.message : String(err);
				transfersState = 'error';
			});
	});

	const usesFiles = (k: string) =>
		k === 'download' || k === 'schedule_download' || k === 'install_du' || k === 'update_du';

	$effect(() => {
		if (usesFiles(kind)) {
			api
				.files()
				.then((f) => {
					files = f;
					if (!fileId && f.length > 0) fileId = f[0].id;
				})
				.catch(() => (files = []));
		}
	});

	function payload(): { kind: string; payload?: unknown } {
		switch (kind) {
			case 'get_parameter_values':
				return { kind, payload: { names: [path] } };
			case 'get_parameter_names':
				return { kind, payload: { path, next_level: true } };
			case 'set_parameter_values':
				return {
					kind,
					payload: { values: [secret ? { name, value, type, secret } : { name, value, type }] }
				};
			case 'add_object':
			case 'delete_object':
				return { kind, payload: { object: path } };
			case 'diagnostic': {
				const params: Record<string, string> = {};
				if (test === 'wifi_neighbors') return { kind, payload: { test, params } };
				params[test === 'download' || test === 'upload' ? 'url' : 'host'] = diagTarget;
				if (diagCount && test !== 'download' && test !== 'upload') {
					params[test === 'trace_route' ? 'tries' : 'count'] = diagCount;
				}
				return { kind, payload: { test, params } };
			}
			case 'operate': {
				const input = Object.fromEntries(
					(selected?.inputs ?? []).filter((a) => args[a]).map((a) => [a, args[a]])
				);
				return { kind, payload: { command, input } };
			}
			case 'download':
				return source === 'stored'
					? { kind, payload: { file_id: fileId } }
					: { kind, payload: { file_type: fileType, url } };
			case 'schedule_inform':
				return { kind, payload: { delay_seconds: delaySeconds } };
			case 'schedule_download': {
				// UI: 1 window, minutes -> s. Server: start/end = s from now.
				const w: Record<string, unknown> = { start: winStart * 60, end: winEnd * 60, mode };
				if (userMessage.trim()) w.user_message = userMessage.trim();
				const file = source === 'stored' ? { file_id: fileId } : { file_type: fileType, url };
				return { kind, payload: { ...file, time_windows: [w] } };
			}
			case 'cancel_transfer':
				return { kind, payload: { task: transferId } };
			case 'install_du': {
				const p: Record<string, unknown> =
					source === 'stored' ? { file_id: fileId } : { url, ...credentials() };
				if (uuid.trim()) p.uuid = uuid.trim();
				if (executionEnv.trim()) p.execution_env = executionEnv.trim();
				return { kind, payload: p };
			}
			case 'update_du': {
				const p: Record<string, unknown> = { uuid: uuid.trim() };
				if (duSource === 'stored') p.file_id = fileId;
				if (duSource === 'external') Object.assign(p, { url }, credentials());
				if (version.trim()) p.version = version.trim();
				return { kind, payload: p };
			}
			case 'uninstall_du': {
				const p: Record<string, unknown> = { uuid: uuid.trim() };
				if (version.trim()) p.version = version.trim();
				if (executionEnv.trim()) p.execution_env = executionEnv.trim();
				return { kind, payload: p };
			}
			default:
				return { kind };
		}
	}

	// Only for an external URL; empty -> left out.
	function credentials(): Record<string, string> {
		const c: Record<string, string> = {};
		if (username) c.username = username;
		if (password) c.password = password;
		return c;
	}

	// Server limit: last end <= 72000 s = 1200 min.
	const windowOk = $derived(winStart >= 0 && winStart < winEnd && winEnd <= 1200);
	const blocked = $derived(kind === 'cancel_transfer' && !transferId);

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (kind === 'factory_reset' && !confirm(m.tasks.confirmFactoryReset)) return;
		if (kind === 'schedule_download' && !windowOk) {
			error = m.tasks.fields.windowInvalid;
			return;
		}
		if (blocked) return;
		if (kind === 'reboot' && !confirm(m.tasks.confirmReboot)) return;
		if ((kind === 'download' || kind === 'schedule_download') && !confirm(m.tasks.confirmDownload))
			return;
		busy = true;
		error = '';
		try {
			const t = await api.createTask(deviceId, payload());
			oncreated(m.tasks.queued(t.connection_request ?? 'skipped'));
		} catch (err) {
			error = err instanceof Error ? err.message : String(err);
		} finally {
			busy = false;
		}
	}

	const input = 'w-full rounded border-slate-300 text-sm';
	const transferLabel = (t: Task) =>
		`${m.tasks.kinds[t.kind] ?? t.kind} · ${formatTime(t.created_at)} · ${t.id.slice(0, 8)}`;
</script>

{#snippet fileSelect()}
	<label class="text-sm md:col-span-3">
		<span class="mb-1 block text-slate-600">{m.tasks.fields.file}</span>
		{#if files.length === 0}
			<p class="py-2 text-slate-500">{m.tasks.fields.noFiles}</p>
		{:else}
			<select bind:value={fileId} required class={input}>
				{#each files as f (f.id)}
					<option value={f.id}
						>{f.name}{f.version ? ` (${f.version})` : ''} · {bytes(f.size_bytes)}</option
					>
				{/each}
			</select>
		{/if}
	</label>
{/snippet}

{#snippet urlInput()}
	<label class="text-sm md:col-span-2">
		<span class="mb-1 block text-slate-600">{m.tasks.fields.url}</span>
		<input bind:value={url} required type="url" class="{input} font-mono" />
	</label>
{/snippet}

{#snippet sourceSelect()}
	<label class="text-sm">
		<span class="mb-1 block text-slate-600">{m.tasks.fields.source}</span>
		<select bind:value={source} class={input}>
			<option value="stored">{m.tasks.fields.stored}</option>
			<option value="external">{m.tasks.fields.external}</option>
		</select>
	</label>
{/snippet}

{#snippet credentialInputs()}
	<label class="text-sm md:col-span-2">
		<span class="mb-1 block text-slate-600">{m.tasks.fields.username}</span>
		<input bind:value={username} autocomplete="off" class={input} />
	</label>
	<label class="text-sm md:col-span-2">
		<span class="mb-1 block text-slate-600">{m.tasks.fields.password}</span>
		<input bind:value={password} type="password" autocomplete="new-password" class={input} />
	</label>
{/snippet}

{#snippet textInput(label: string, get: () => string, set: (v: string) => void, req = false)}
	<label class="text-sm md:col-span-2">
		<span class="mb-1 block text-slate-600">{label}</span>
		<input bind:value={get, set} required={req} class="{input} font-mono" />
	</label>
{/snippet}

<form
	onsubmit={submit}
	class="grid grid-cols-1 gap-3 rounded-md border border-slate-200 bg-white p-4 md:grid-cols-6"
>
	<label class="text-sm md:col-span-2">
		<span class="mb-1 block text-slate-600">{m.tasks.kind}</span>
		<select bind:value={kind} class={input}>
			{#each kinds as k (k)}<option value={k}>{m.tasks.kinds[k]}</option>{/each}
		</select>
	</label>

	{#if kind === 'get_parameter_values' || kind === 'get_parameter_names'}
		<label class="text-sm md:col-span-4">
			<span class="mb-1 block text-slate-600">{m.tasks.fields.path}</span>
			<input bind:value={path} required class="{input} font-mono" />
		</label>
	{:else if kind === 'add_object' || kind === 'delete_object'}
		<label class="text-sm md:col-span-4">
			<span class="mb-1 block text-slate-600">{m.tasks.fields.object}</span>
			<input bind:value={path} required pattern=".*\.$" class="{input} font-mono" />
		</label>
	{:else if kind === 'set_parameter_values'}
		<label class="text-sm md:col-span-2">
			<span class="mb-1 block text-slate-600">{m.tasks.fields.name}</span>
			<input bind:value={name} required list="{uid}-paths" class="{input} font-mono" />
			<datalist id="{uid}-paths">
				{#each writablePaths as p (p)}<option value={p}></option>{/each}
			</datalist>
		</label>
		<label class="text-sm">
			<span class="mb-1 block text-slate-600">{m.tasks.fields.value}</span>
			<input bind:value type={secret ? 'password' : 'text'} autocomplete="off" class={input} />
			<span
				class="mt-1 flex items-center gap-1 text-xs text-slate-600"
				title={m.tasks.fields.secretHint}
			>
				<input type="checkbox" bind:checked={secret} />
				{m.tasks.fields.secret}
			</span>
		</label>
		<label class="text-sm">
			<span class="mb-1 block text-slate-600">{m.tasks.fields.type}</span>
			<select bind:value={type} class={input}>
				{#each typeOptions as t (t)}
					<option>{t}</option>
				{/each}
			</select>
			{#if storedType}<span class="mt-1 block text-xs text-slate-600"
					>{m.tasks.fields.typeFromStored(storedType)}</span
				>{/if}
		</label>
	{:else if kind === 'diagnostic'}
		<label class="text-sm">
			<span class="mb-1 block text-slate-600">{m.tasks.fields.test}</span>
			<select bind:value={test} class={input}>
				{#each Object.keys(m.tasks.fields.tests) as t (t)}<option value={t}
						>{m.tasks.fields.tests[t]}</option
					>{/each}
			</select>
		</label>
		{#if test !== 'wifi_neighbors'}
			<label class="text-sm md:col-span-2">
				<span class="mb-1 block text-slate-600">{m.tasks.fields.target}</span>
				<input bind:value={diagTarget} required class="{input} font-mono" />
			</label>
		{/if}
		{#if test !== 'download' && test !== 'upload' && test !== 'wifi_neighbors'}
			<label class="text-sm">
				<span class="mb-1 block text-slate-600">{m.tasks.fields.count}</span>
				<input bind:value={diagCount} type="number" min="1" class={input} />
			</label>
		{/if}
	{:else if kind === 'operate'}
		<label class="text-sm md:col-span-4">
			<span class="mb-1 block text-slate-600">{m.tasks.fields.command}</span>
			<input
				bind:value={command}
				required
				pattern=".*\(\)$"
				list="usp-commands"
				class="{input} font-mono"
			/>
			<datalist id="usp-commands">
				{#each commands as c (c.path)}<option value={c.path}>{c.type}</option>{/each}
			</datalist>
			<span class="mt-1 block text-xs text-slate-500"
				>{commands.length === 0
					? m.tasks.fields.noModel
					: command.includes('{i}')
						? m.tasks.fields.commandHint
						: selected?.type === 'async'
							? m.tasks.fields.async
							: ''}</span
			>
		</label>
		{#if selected && selected.inputs.length > 0}
			<fieldset class="grid min-w-0 grid-cols-1 gap-3 md:col-span-6 md:grid-cols-3">
				<legend class="mb-1 text-sm text-slate-600">{m.tasks.fields.inputs}</legend>
				{#each selected.inputs as a (a)}
					<label class="text-sm">
						<span class="mb-1 block font-mono text-xs text-slate-600">{a}</span>
						<input bind:value={args[a]} class={input} />
					</label>
				{/each}
			</fieldset>
		{/if}
	{:else if kind === 'download' || kind === 'schedule_download'}
		{@render sourceSelect()}
		{#if source === 'stored'}
			{@render fileSelect()}
		{:else}
			{@render urlInput()}
			<label class="text-sm">
				<span class="mb-1 block text-slate-600">{m.tasks.fields.fileType}</span>
				<input bind:value={fileType} class={input} />
			</label>
		{/if}
		{#if kind === 'schedule_download'}
			<label class="text-sm">
				<span class="mb-1 block text-slate-600">{m.tasks.fields.windowStart}</span>
				<input bind:value={winStart} type="number" min="0" max="1199" required class={input} />
			</label>
			<label class="text-sm">
				<span class="mb-1 block text-slate-600">{m.tasks.fields.windowEnd}</span>
				<input bind:value={winEnd} type="number" min="1" max="1200" required class={input} />
			</label>
			<label class="text-sm md:col-span-2">
				<span class="mb-1 block text-slate-600">{m.tasks.fields.mode}</span>
				<select bind:value={mode} class={input}>
					{#each Object.keys(m.tasks.fields.modes) as v (v)}
						<option value={v}>{m.tasks.fields.modes[v]}</option>
					{/each}
				</select>
			</label>
			<label class="text-sm md:col-span-2">
				<span class="mb-1 block text-slate-600">{m.tasks.fields.userMessage}</span>
				<input bind:value={userMessage} class={input} />
			</label>
		{/if}
	{:else if kind === 'schedule_inform'}
		<label class="text-sm md:col-span-2">
			<span class="mb-1 block text-slate-600">{m.tasks.fields.delaySeconds}</span>
			<input bind:value={delaySeconds} type="number" min="1" step="1" required class={input} />
		</label>
	{:else if kind === 'cancel_transfer'}
		<label class="text-sm md:col-span-4">
			<span class="mb-1 block text-slate-600">{m.tasks.fields.transfer}</span>
			{#if transfersState === 'loading'}
				<p class="py-2 text-slate-500">{m.tasks.fields.transfersLoading}</p>
			{:else if transfersState === 'error'}
				<p class="py-2 break-words text-red-700">{m.tasks.fields.transfersError(transfersError)}</p>
			{:else if transfers.length === 0}
				<p class="py-2 text-slate-500">{m.tasks.fields.noWaitingTransfer}</p>
			{:else}
				<select bind:value={transferId} required class={input}>
					{#each transfers as t (t.id)}<option value={t.id} title={formatTimeFull(t.created_at)}
							>{transferLabel(t)}</option
						>{/each}
				</select>
			{/if}
		</label>
	{:else if kind === 'install_du'}
		{@render sourceSelect()}
		{#if source === 'stored'}
			{@render fileSelect()}
		{:else}
			{@render urlInput()}
			{@render credentialInputs()}
		{/if}
		{@render textInput(
			m.tasks.fields.uuidOptional,
			() => uuid,
			(v) => (uuid = v)
		)}
		{@render textInput(
			m.tasks.fields.executionEnv,
			() => executionEnv,
			(v) => (executionEnv = v)
		)}
	{:else if kind === 'update_du'}
		{@render textInput(
			m.tasks.fields.uuid,
			() => uuid,
			(v) => (uuid = v),
			true
		)}
		<label class="text-sm">
			<span class="mb-1 block text-slate-600">{m.tasks.fields.source}</span>
			<select bind:value={duSource} class={input}>
				<option value="none">{m.tasks.fields.noSource}</option>
				<option value="stored">{m.tasks.fields.stored}</option>
				<option value="external">{m.tasks.fields.external}</option>
			</select>
		</label>
		{#if duSource === 'stored'}
			{@render fileSelect()}
		{:else if duSource === 'external'}
			{@render urlInput()}
			{@render credentialInputs()}
		{/if}
		{@render textInput(
			m.tasks.fields.version,
			() => version,
			(v) => (version = v)
		)}
	{:else if kind === 'uninstall_du'}
		{@render textInput(
			m.tasks.fields.uuid,
			() => uuid,
			(v) => (uuid = v),
			true
		)}
		{@render textInput(
			m.tasks.fields.version,
			() => version,
			(v) => (version = v)
		)}
		{@render textInput(
			m.tasks.fields.executionEnvCwmp,
			() => executionEnv,
			(v) => (executionEnv = v)
		)}
	{/if}

	<div class="flex flex-wrap items-end gap-y-2 md:col-span-6">
		<button
			disabled={busy || blocked}
			class="rounded bg-teal-700 px-4 py-2 text-sm text-white hover:bg-teal-800 disabled:opacity-50"
			>{m.tasks.submit}</button
		>
		{#if error}<p class="ml-3 min-w-0 text-sm break-words text-red-700">{error}</p>{/if}
	</div>
</form>
