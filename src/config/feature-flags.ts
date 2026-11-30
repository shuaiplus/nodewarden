const TRUTHY_FLAG_VALUES = new Set(['1', 'true', 'yes', 'on']);
const FALSY_FLAG_VALUES = new Set(['0', 'false', 'no', 'off']);

/**
 * Parses a Workers text variable into a boolean.
 *
 * Unset/blank values fall back to `defaultValue`; unknown values also fall back
 * to `defaultValue`, so a typo can never silently enable a feature.
 */
export function parseBooleanFlag(raw: string | undefined, defaultValue: boolean): boolean {
  const value = String(raw ?? '').trim().toLowerCase();
  if (!value) return defaultValue;
  if (TRUTHY_FLAG_VALUES.has(value)) return true;
  if (FALSY_FLAG_VALUES.has(value)) return false;
  return defaultValue;
}

/**
 * Whether this Worker may fetch website icons from third-party services
 * (favicon.im, icons.bitwarden.net) for the login hosts stored in vault items.
 *
 * That lookup discloses "which sites this user has accounts on" to those third
 * parties, so it is OFF unless the operator explicitly opts in with
 * WEBSITE_ICONS=1. When disabled, /icons/<host>/icon.png returns the built-in
 * globe SVG and no outbound request is made.
 *
 * The environment is typed as `object` on purpose: this module stays free of
 * `../types` imports, so it can be unit tested without loading the Cloudflare
 * runtime (`cloudflare:workers`) or the D1 bindings. The value itself is
 * validated by `parseBooleanFlag`, so an untyped read cannot fail open.
 */
export function isWebsiteIconProxyEnabled(env: object): boolean {
  const raw = (env as { WEBSITE_ICONS?: unknown }).WEBSITE_ICONS;
  return parseBooleanFlag(typeof raw === 'string' ? raw : undefined, false);
}
