// One time format for the UI (ADR-116): ISO date, 24 h, browser zone.
// Date getters only -> no dependency on the browser locale.

type When = string | number | Date | null | undefined;

const pad = (n: number, w = 2) => String(n).padStart(w, '0');

function toDate(v: When): Date | null {
	if (v === null || v === undefined || v === '') return null;
	const d = v instanceof Date ? v : new Date(v);
	return Number.isNaN(d.getTime()) ? null : d;
}

/** Zone of that instant: `UTC`, `UTC+09:00`, `UTC+05:30`; DST-correct per instant. */
export function zoneLabel(date: Date = new Date()): string {
	// getTimezoneOffset = UTC - local in min -> sign flipped.
	const off = -date.getTimezoneOffset();
	if (off === 0) return 'UTC';
	const a = Math.abs(off);
	return `UTC${off < 0 ? '-' : '+'}${pad(Math.floor(a / 60))}:${pad(a % 60)}`;
}

/** `2026-12-04 15:12` in the browser zone; null or invalid -> `never`. */
export function formatTime(iso: When, never = '—'): string {
	const d = toDate(iso);
	if (!d) return never;
	return (
		`${pad(d.getFullYear(), 4)}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
		`${pad(d.getHours())}:${pad(d.getMinutes())}`
	);
}

/** `2026-12-04 15:12:07 UTC+09:00`; null or invalid -> `never`. */
export function formatTimeFull(iso: When, never = '—'): string {
	const d = toDate(iso);
	if (!d) return never;
	return `${formatTime(d)}:${pad(d.getSeconds())} ${zoneLabel(d)}`;
}
