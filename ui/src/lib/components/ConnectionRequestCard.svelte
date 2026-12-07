<script lang="ts">
	import { api, ago, type Device, type Parameter } from '$lib/api';
	import { m } from '$lib/messages';
	import { can } from '$lib/roles';
	import { formatTime, formatTimeFull } from '$lib/time';

	let {
		device,
		params,
		onchanged
	}: { device: Device; params: Parameter[]; onchanged: () => void | Promise<void> } = $props();

	const t = m.device.connection;

	// What the device says it supports (TR-181, TR-098 roots), if read.
	const advertised = $derived(
		params.find((p) =>
			['Device', 'InternetGatewayDevice'].some(
				(root) => p.path === `${root}.ManagementServer.SupportedConnReqMethods`
			)
		)?.value || null
	);

	let busy = $state(false);
	let result = $state('');

	// Phone: intro + details behind a toggle (closed). Desktop always shows them.
	let open = $state(false);
	const deviceId = $derived(device.id);
	$effect(() => {
		// Page reused for another device (twin link) -> closed again.
		void deviceId;
		open = false;
	});

	// Copy of `unreachable_url` (core wake.rs): private, CGNAT, loopback, link-local host.
	// Host names -> reachable, as on the server.
	const V4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
	function unreachableUrl(url: string): boolean {
		const i = url.indexOf('://');
		let host = (i < 0 ? url : url.slice(i + 3)).split(/[/?]/)[0];
		// `[v6]:port`, `[v6]`, `v4:port`, `name:port` or bare host.
		host = host.startsWith('[') ? host.slice(1).split(']')[0] : host.split(':')[0];
		if (V4.test(host)) {
			const [a, b] = host.split('.').map(Number);
			return (
				a === 10 ||
				(a === 172 && b >= 16 && b < 32) ||
				(a === 192 && b === 168) ||
				a === 127 ||
				(a === 169 && b === 254) ||
				(a === 100 && b >= 64 && b < 128)
			);
		}
		if (!host.includes(':')) return false;
		// IPv6: URL parser validates + compresses -> `[::1]`, `[fd00::1]`; invalid -> host name.
		let v6: string;
		try {
			v6 = new URL(`http://[${host}]/`).hostname.slice(1, -1);
		} catch {
			return false;
		}
		const first = parseInt(v6.split(':')[0] || '0', 16);
		return v6 === '::1' || (first & 0xfe00) === 0xfc00;
	}

	// Phone summary line, same order and skip rule as the server (core wake.rs `wake_inner`):
	// XMPP session, then HTTP URL, then UDP; HTTP skipped when UDP is known and the URL host
	// is unreachable from outside.
	const methods = $derived.by(() => {
		const url = device.connection_request_url;
		const udp = !!device.udp_cr_address;
		const http = !!url && !(udp && unreachableUrl(url));
		return [
			device.xmpp_connected_at ? t.methods.xmpp : null,
			http ? t.methods.http : null,
			udp ? t.methods.udp : null
		].filter((x): x is string => x !== null);
	});

	async function send() {
		busy = true;
		try {
			result = m.device.wakeResult((await api.wake(device.id)).connection_request);
		} catch (err) {
			result = err instanceof Error ? err.message : String(err);
		} finally {
			busy = false;
		}
		// Card shows what the wake recorded.
		await onchanged();
	}
</script>

<section class="mt-4 rounded-md border border-slate-200 bg-white p-4">
	<div class="flex flex-wrap items-start gap-4">
		<div class="min-w-0">
			<h2 class="text-sm font-medium text-slate-700">{t.title}</h2>
			<p class="text-xs text-slate-500 {open ? '' : 'hidden md:block'}">{t.intro}</p>
			<p class="text-sm text-slate-600 md:hidden">{m.device.crSummary(methods)}</p>
		</div>
		<!-- Wake = POST -> operator+. Details list stays for viewers. -->
		{#if can('operator')}
			<button
				onclick={send}
				disabled={busy}
				class="rounded border border-slate-300 px-3 py-2.5 text-sm hover:bg-slate-100 disabled:opacity-50 md:ml-auto md:py-1.5"
				>{busy ? t.sending : m.device.wake}</button
			>
		{/if}
	</div>
	<button
		type="button"
		onclick={() => (open = !open)}
		aria-expanded={open}
		class="mt-2 py-2 text-sm text-teal-800 hover:underline md:hidden"
		>{open ? m.device.hideDetails : m.device.showDetails}</button
	>
	<!-- Phones: label above its value. -->
	<dl
		class="mt-3 {open
			? 'grid'
			: 'hidden md:grid'} grid-cols-1 gap-x-6 text-sm md:grid-cols-[max-content_1fr] md:gap-y-2 [&>dt]:mt-2 [&>dt:first-child]:mt-0 md:[&>dt]:mt-0"
	>
		<dt class="text-slate-500">{t.http}</dt>
		<dd class="font-mono break-all">{device.connection_request_url || t.httpNone}</dd>

		<dt class="text-slate-500">{t.xmpp}</dt>
		<dd>
			{#if device.xmpp_connected_at}
				<span class="rounded bg-sky-100 px-1.5 py-0.5 text-xs text-sky-800"
					>{m.devices.xmppBadge}</span
				>
				{t.xmppConnected(formatTime(device.xmpp_connected_at), ago(device.xmpp_connected_at))}
				{#if device.xmpp_jid}<div class="font-mono text-xs break-all text-slate-600">
						{t.xmppJid(device.xmpp_jid)}
					</div>{/if}
			{:else}
				<span class="text-slate-600">{t.xmppNotConnected}</span>
			{/if}
		</dd>

		<dt class="text-slate-500">{t.udp}</dt>
		<dd>
			{#if device.udp_cr_address}
				<span class="font-mono break-all md:break-normal">{device.udp_cr_address}</span>
				{#if device.udp_cr_seen_at}
					<span class="text-slate-500" title={formatTimeFull(device.udp_cr_seen_at)}
						>{t.udpKnown(ago(device.udp_cr_seen_at))}</span
					>
				{/if}
			{:else}
				<span class="text-slate-600">{t.udpNone}</span>
			{/if}
		</dd>

		{#if advertised}
			<dt class="text-slate-500">{t.advertised}</dt>
			<dd>
				<span class="font-mono break-all md:break-normal">{advertised}</span>
				<div class="text-xs text-slate-500">{t.advertisedNote}</div>
			</dd>
		{/if}

		<dt class="text-slate-500">{t.lastWake}</dt>
		<dd>
			{#if device.last_wake_at}
				<span title={formatTimeFull(device.last_wake_at)}>{ago(device.last_wake_at)}</span>
				<span class="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-700"
					>{device.last_wake_method
						? t.via(t.methods[device.last_wake_method] ?? device.last_wake_method)
						: t.nothingSent}</span
				>
				<span class="break-all">{device.last_wake_outcome ?? ''}</span>
			{:else}
				<span class="text-slate-600">{t.neverWoken}</span>
			{/if}
		</dd>
	</dl>
	{#if result}<p class="mt-3 rounded bg-slate-100 px-3 py-2 text-sm">{result}</p>{/if}
</section>
