/** Prefix for optional response metadata (camelCase keys → HTTP header names). */
export const MOH_EXTRA_HEADER_PREFIX = "X-MoH-Extra-";

function titleCaseWord(w: string): string {
  if (!w) return w;
  return w.charAt(0).toUpperCase() + w.slice(1).toLowerCase();
}

/**
 * Maps a camelCase extra key to the corresponding `X-MoH-Extra-*` header name.
 * Examples: `title` → `X-MoH-Extra-Title`, `iconUrl` → `X-MoH-Extra-Icon-Url`.
 */
export function extraKeyToHeaderName(key: string): string {
  const trimmed = key.trim();
  if (!trimmed) {
    throw new Error('MoHProto: setExtra key must be non-empty');
  }
  const words = trimmed
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .split(/[\s_-]+/)
    .filter(Boolean);
  const suffix = words.map(titleCaseWord).join("-");
  return `${MOH_EXTRA_HEADER_PREFIX}${suffix}`;
}

const EXTRA_PREFIX_LOWER = MOH_EXTRA_HEADER_PREFIX.toLowerCase();

/**
 * Parses an `X-MoH-Extra-*` header name (any casing) into a camelCase key, or `null` if not an extra header.
 */
export function extraHeaderNameToKey(headerName: string): string | null {
  const lower = headerName.toLowerCase();
  if (!lower.startsWith(EXTRA_PREFIX_LOWER)) {
    return null;
  }
  const rest = headerName.slice(EXTRA_PREFIX_LOWER.length);
  const parts = rest.split("-").filter(Boolean);
  if (parts.length === 0) {
    return null;
  }
  const lowerParts = parts.map((x) => x.toLowerCase());
  return (
    lowerParts[0]! + lowerParts.slice(1).map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join("")
  );
}

/**
 * Parses every `X-MoH-Extra-*` header from `headers` into a camelCase key → value map.
 * Use with `response.headers` from `fetch`, or any other {@link Headers} instance.
 */
export function parseMoHExtraHeaders(headers: Headers): Record<string, string> {
  const extra: Record<string, string> = {};
  headers.forEach((value, name) => {
    const key = extraHeaderNameToKey(name);
    if (key !== null) {
      extra[key] = value;
    }
  });
  return extra;
}
