// Bitwarden's DeviceType enum, shared by the server and all clients.
// Source: https://github.com/bitwarden/server/blob/main/src/Libraries/Clients/DeviceType.cs
// Keep this in sync with deviceTypeName() in src/handlers/auth-requests.ts.
const DEVICE_TYPE_LABELS: Record<number, string> = {
  0: 'Android',
  1: 'iOS',
  2: 'Chrome Extension',
  3: 'Firefox Extension',
  4: 'Opera Extension',
  5: 'Edge Extension',
  6: 'Windows Desktop',
  7: 'macOS Desktop',
  8: 'Linux Desktop',
  9: 'Chrome',
  10: 'Firefox',
  11: 'Opera',
  12: 'Edge',
  13: 'Internet Explorer',
  14: 'Unknown Browser',
  15: 'Android',
  16: 'Windows UWP',
  17: 'Safari',
  18: 'Vivaldi',
  19: 'Vivaldi Extension',
  20: 'Safari Extension',
  21: 'SDK',
  22: 'Server',
  23: 'Windows CLI',
  24: 'macOS CLI',
  25: 'Linux CLI',
  26: 'DuckDuckGo',
  27: 'DuckDuckGo Extension',
};

export function deviceTypeLabel(type: number | null | undefined): string {
  if (type === null || type === undefined) return 'Unknown Browser';
  const value = Number(type);
  if (!Number.isFinite(value)) return 'Unknown Browser';
  return DEVICE_TYPE_LABELS[value] ?? 'Unknown Browser';
}
