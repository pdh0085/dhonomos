import type { Me } from './api';
import { session } from './session.svelte';

/** Caller role, as `/auth/me` gives it (scoped admin -> operator). */
export type Role = Me['role'];

const rank: Record<Role, number> = { viewer: 0, operator: 1, admin: 2 };

/**
 * Caller role >= `min` (viewer < operator < admin).
 * `session.me` null (not known yet) -> false.
 * Reads `session.me` at call time -> reactive in `$derived` or markup.
 */
export function can(min: Role): boolean {
	const me = session.me;
	return !!me && (rank[me.role] ?? -1) >= rank[min];
}

/** `can(min)` + no device scope. Server refuses fleet-wide writes for scoped callers. */
export function canFleet(min: Role): boolean {
	return can(min) && !session.me?.scope;
}
