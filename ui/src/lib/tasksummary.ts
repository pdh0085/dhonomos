// Tasks tab: one-line result summary, fault code for hints, automatic-task filter.
// Pure helpers, no DOM. Full data stays in TaskDetail.
import type { Task } from '$lib/api';

/** Created by the server itself (bootstrap, boot, STUN, credentials, ...). */
export function isAutomatic(t: Task): boolean {
	return (t.created_by ?? '').startsWith('system:');
}

// Server task error = `fault_text` in core/cwmp.rs: "9003 Invalid arguments | Device.X: 9007 Invalid value".
function codeAt(text: string): number | null {
	const hit = /^([89]\d{3})(?:\s|$)/.exec(text);
	return hit ? Number(hit[1]) : null;
}

/** Leading CWMP fault code (8xxx/9xxx) of a task error, else null. */
export function faultCode(error: string | null): number | null {
	return error ? codeAt(error.trim()) : null;
}

/**
 * Code to hint on: first per-parameter SPV fault ("| path: 9006 ...") with a hint,
 * else the leading code. 9003 alone says little; the parameter code says what to fix.
 */
export function hintCode(error: string | null, known: (code: number) => boolean): number | null {
	if (!error) return null;
	for (const part of error.split(' | ').slice(1)) {
		// Paths never contain ': '; the fault string after the code may.
		const colon = part.indexOf(': ');
		const code = colon < 0 ? null : codeAt(part.slice(colon + 2));
		if (code !== null && known(code)) return code;
	}
	const lead = faultCode(error);
	return lead !== null && known(lead) ? lead : null;
}

function clip(s: string, n: number): string {
	return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

function short(v: unknown): string {
	if (v === null || v === undefined) return '';
	if (Array.isArray(v)) return `${v.length} item${v.length === 1 ? '' : 's'}`;
	if (typeof v === 'object') {
		const keys = Object.keys(v as Record<string, unknown>);
		// One field -> "name: value" says more than "1 field".
		if (keys.length === 1) {
			const inner = (v as Record<string, unknown>)[keys[0]];
			const s = typeof inner === 'object' && inner !== null ? short(inner) : String(inner);
			return clip(`${keys[0]}: ${s}`, 80);
		}
		return `${keys.length} fields`;
	}
	return clip(String(v), 80);
}

/** Error: first line (<= 120 chars). Else result in short form. Else "". */
export function summary(t: Task): string {
	if (t.error) return clip(t.error.split('\n')[0], 120);
	return short(t.result);
}
