<script lang="ts" module>
	import { m } from '$lib/messages';

	/** Policy as sent to POST /jobs; the dialog only reads it. */
	export interface JobPolicy {
		stages: number[];
		max_in_flight: number;
		batch_size: number;
		auto_advance: boolean;
		task: { max_attempts: number; expires_in_seconds: number };
		abort_failure_rate?: number;
		gate_success_rate?: number;
		verify?: { software_version: string; within_seconds: number };
		// time_zone set -> server ignores utc_offset_minutes; older jobs carry only the offset.
		window?: { start: string; end: string; time_zone?: string; utc_offset_minutes?: number };
	}

	export interface ReviewLine {
		label: string;
		value: string;
	}

	/** Rollout lines; shared with the job page's change record. */
	export function policyLines(policy: JobPolicy): ReviewLine[] {
		const r = m.jobs.review;
		return [
			{ label: m.jobs.stagesLabel, value: r.stages(policy.stages) },
			{ label: m.jobs.maxInFlight, value: String(policy.max_in_flight) },
			{ label: m.jobs.batchSize, value: String(policy.batch_size) },
			{
				label: m.jobs.abortRate,
				value: policy.abort_failure_rate !== undefined ? String(policy.abort_failure_rate) : r.off
			},
			{
				label: m.jobs.gateRate,
				value: policy.gate_success_rate !== undefined ? String(policy.gate_success_rate) : r.off
			},
			{ label: m.jobs.autoAdvance, value: policy.auto_advance ? r.yes : r.no },
			{
				label: m.jobs.verify,
				value: policy.verify
					? r.verifyIn(
							policy.verify.software_version,
							Math.round(policy.verify.within_seconds / 60)
						)
					: r.notChecked
			},
			{ label: m.jobs.expiryHours, value: r.hours(policy.task.expires_in_seconds / 3600) }
		];
	}

	export function windowText(policy: JobPolicy): string {
		const r = m.jobs.review;
		const w = policy.window;
		if (!w) return r.noWindow;
		// Server: start == end -> empty range, the job never dispatches.
		if (w.start === w.end) return r.neverOpen(w.start);
		return r.daily(w.start, w.end, w.time_zone ?? m.jobs.offset(w.utc_offset_minutes ?? 0));
	}

	/** Server's four-eyes 403 text prefix (T135). */
	export function isFourEyes(err: unknown): boolean {
		return err instanceof Error && err.message.startsWith('four-eyes is on');
	}
</script>

<script lang="ts">
	import { onMount } from 'svelte';
	import { api, type Device, type DeviceFilter } from '$lib/api';
	import ErrorBox from '$lib/components/ErrorBox.svelte';
	import Modal from '$lib/components/Modal.svelte';

	let {
		target,
		policy,
		taskLabel,
		taskLines,
		targetLines,
		onstart,
		ondraft,
		oncancel
	}: {
		target: DeviceFilter;
		policy: JobPolicy;
		/** Task kind, human-readable. */
		taskLabel: string;
		/** Key payload fields; secret values already masked by the caller. */
		taskLines: ReviewLine[];
		/** One line per set filter; empty = all active devices. */
		targetLines: string[];
		/** Create + start; throws -> error shown here. */
		onstart: () => Promise<void>;
		/** Four-eyes refused the start -> offer to save as draft instead; throws -> shown here. */
		ondraft?: () => Promise<void>;
		oncancel: () => void;
	} = $props();

	const SAMPLE = 5;

	let result = $state<{ count: number; sample: Device[] } | null>(null);
	let loadError = $state<unknown>(null);
	let typed = $state('');
	let busy = $state(false);
	let startError = $state<unknown>(null);

	// Fresh count on open: page preview may be old, devices change.
	async function load() {
		result = null;
		loadError = null;
		try {
			result = await api.previewJob(target);
		} catch (err) {
			loadError = err;
		}
	}
	onMount(load);

	const count = $derived(result?.count ?? 0);
	const confirmed = $derived(result !== null && count > 0 && typed.trim() === String(count));

	const r = m.jobs.review;
	const policyItems = $derived(policyLines(policy));
	const windowLine = $derived(windowText(policy));

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (!confirmed || busy) return;
		busy = true;
		startError = null;
		try {
			await onstart();
		} catch (err) {
			startError = err;
		} finally {
			busy = false;
		}
	}

	async function saveDraft() {
		if (!ondraft || busy) return;
		busy = true;
		try {
			await ondraft();
		} catch (err) {
			startError = err;
		} finally {
			busy = false;
		}
	}
</script>

{#snippet lines(items: ReviewLine[])}
	<dl class="grid grid-cols-1 gap-x-4 gap-y-1 md:grid-cols-[14rem_1fr]">
		{#each items as l, i (i)}
			<dt class="text-slate-600">{l.label}</dt>
			<dd class="mb-1 font-mono text-xs break-all md:mb-0 md:text-sm">{l.value}</dd>
		{/each}
	</dl>
{/snippet}

<Modal title={r.title} onclose={oncancel}>
	<form onsubmit={submit} class="space-y-4">
		<section>
			<h3 class="mb-1 font-medium">{r.task}: {taskLabel}</h3>
			{#if taskLines.length}{@render lines(taskLines)}{/if}
		</section>

		<section>
			<h3 class="mb-1 font-medium">{r.target}</h3>
			{#if targetLines.length}
				<ul class="list-disc space-y-0.5 pl-6">
					{#each targetLines as t, i (i)}<li class="break-all">{t}</li>{/each}
				</ul>
			{:else}
				<p class="font-medium text-amber-800">{m.jobs.allActive}</p>
			{/if}
		</section>

		<section>
			<h3 class="mb-1 font-medium">{r.devices}</h3>
			{#if loadError}
				<ErrorBox error={loadError} onretry={load} />
			{:else if result === null}
				<p class="text-slate-500">{r.counting}</p>
			{:else if count === 0}
				<p class="text-slate-700">{r.none}</p>
			{:else}
				<p class="font-medium">{r.count(count)}</p>
				{#if result.sample.length}
					<p class="mt-1 text-xs text-slate-600">
						{r.sample}:
						<span class="font-mono break-all"
							>{result.sample
								.slice(0, SAMPLE)
								.map((d) => d.serial_number ?? d.endpoint_id ?? d.id)
								.join(', ')}</span
						>
					</p>
				{/if}
			{/if}
		</section>

		<section>
			<h3 class="mb-1 font-medium">{r.policy}</h3>
			{@render lines(policyItems)}
		</section>

		<section>
			<h3 class="mb-1 font-medium">{r.window}</h3>
			<p class="break-words">{windowLine}</p>
		</section>

		{#if result !== null && count > 0}
			<label class="block"
				><span>{r.confirm(count)}</span><input
					bind:value={typed}
					inputmode="numeric"
					autocomplete="off"
					spellcheck="false"
					class="mt-1 block w-40 rounded border-slate-300 text-base md:text-sm"
				/></label
			>
			{#if !confirmed}<p class="text-xs text-slate-700">{r.mismatch(count)}</p>{/if}
		{/if}
		{#if startError}<ErrorBox error={startError} onretry={() => (startError = null)} />{/if}
		{#if ondraft && isFourEyes(startError)}
			<button
				type="button"
				disabled={busy}
				onclick={saveDraft}
				class="rounded border border-teal-700 px-4 py-2 text-teal-800 hover:bg-teal-50 disabled:opacity-50"
				>{r.draftInstead}</button
			>
		{/if}
		<div class="flex flex-wrap gap-2">
			<button
				disabled={busy || !confirmed}
				class="rounded bg-teal-700 px-4 py-2 text-white hover:bg-teal-800 disabled:opacity-50"
				>{busy ? r.working : r.submit}</button
			>
			<button
				type="button"
				onclick={oncancel}
				class="rounded border border-slate-300 bg-white px-4 py-2 hover:bg-slate-50"
				>{m.common.cancel}</button
			>
		</div>
	</form>
</Modal>
