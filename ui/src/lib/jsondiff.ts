// Leaf diff of 2 JSON values (preset revisions, ADR-116). Pure, no DOM.
// Values come from the API as they are -> masked secrets (`********`) stay masked.

export interface DiffRow {
	path: string;
	/** null -> leaf added. */
	before: string | null;
	/** null -> leaf removed. */
	after: string | null;
}

function isObject(v: unknown): v is Record<string, unknown> {
	return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** path -> JSON text of each leaf. Paths `a.b`, `a[0].b`; `{}` / `[]` = leaf.
 *  `undefined` -> no leaves (= nothing there, e.g. before the first revision). */
export function flatten(value: unknown): Map<string, string> {
	const out = new Map<string, string>();
	const walk = (v: unknown, path: string) => {
		if (v === undefined) return;
		if (Array.isArray(v) && v.length > 0) {
			v.forEach((item, i) => walk(item, `${path}[${i}]`));
		} else if (isObject(v) && Object.keys(v).length > 0) {
			for (const [k, item] of Object.entries(v)) walk(item, path ? `${path}.${k}` : k);
		} else {
			out.set(path, JSON.stringify(v));
		}
	};
	walk(value, '');
	return out;
}

/** Changed + added (`before` null) + removed (`after` null) leaves, sorted by path. */
export function diff(before: unknown, after: unknown): DiffRow[] {
	const a = flatten(before);
	const b = flatten(after);
	const rows: DiffRow[] = [];
	for (const [path, old] of a) {
		const now = b.get(path);
		if (now === undefined) rows.push({ path, before: old, after: null });
		else if (now !== old) rows.push({ path, before: old, after: now });
	}
	for (const [path, now] of b) {
		if (!a.has(path)) rows.push({ path, before: null, after: now });
	}
	// Plain code-unit order -> same order on every browser locale.
	return rows.sort((x, y) => (x.path < y.path ? -1 : x.path > y.path ? 1 : 0));
}
