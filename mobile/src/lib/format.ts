// Human-readable labels for network facts.

import { DeviceLink } from './api';

/** "Wi-Fi 6E", "Wi-Fi 5", "older Wi-Fi (a/b/g)". */
export function wifiGeneration(standard: number | null | undefined, band?: string | null) {
  if (standard == null) return null;
  if (standard === 0) return 'older Wi-Fi (a/b/g)';
  return `Wi-Fi ${standard}${standard === 6 && band === '6 GHz' ? 'E' : ''}`;
}

const IEEE: Record<number, string> = { 4: '802.11n', 5: '802.11ac', 6: '802.11ax', 7: '802.11be' };

export function wifiStandardLong(standard: number | null | undefined, band?: string | null) {
  const gen = wifiGeneration(standard, band);
  return gen && standard && IEEE[standard] ? `${gen} (${IEEE[standard]})` : gen;
}

/** 2500 -> "2.5 Gbps", 866 -> "866 Mbps". */
export function speedLabel(mbps: number | null | undefined) {
  if (mbps == null) return null;
  if (mbps >= 1000) return `${+(mbps / 1000).toFixed(1)} Gbps`;
  return `${Math.round(mbps)} Mbps`;
}

export function bpsLabel(bps: number | null | undefined) {
  return bps == null ? null : speedLabel(bps / 1_000_000);
}

export function signalLabel(dbm: number | null | undefined) {
  if (dbm == null) return null;
  const quality = dbm >= -50 ? 'excellent' : dbm >= -60 ? 'good' : dbm >= -70 ? 'fair' : 'weak';
  return `${dbm} dBm (${quality})`;
}

/** ▂▄▆█ with the unlit bars dimmed by the caller. */
export function signalBars(dbm: number | null | undefined) {
  if (dbm == null) return 0;
  return dbm >= -55 ? 4 : dbm >= -65 ? 3 : dbm >= -75 ? 2 : 1;
}

/** One line for lists: "Wi-Fi 6 · 2.4 GHz", "Wired · 1 Gbps", with "?" when only likely. */
export function connectionShort(c: DeviceLink | null | undefined) {
  if (!c) return null;
  const parts =
    c.medium === 'wired'
      ? ['Wired', speedLabel(c.speed_mbps)]
      : [wifiGeneration(c.wifi_standard, c.band) ?? 'Wi-Fi', c.band];
  return parts.filter(Boolean).join(' · ') + (c.confidence === 'likely' ? '?' : '');
}

export function durationLabel(secs: number | null | undefined) {
  if (secs == null) return null;
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}

const COMPANY_SUFFIX = /[\s,.]+(co|corp|corporation|inc|incorporated|ltd|limited|llc|gmbh|ag|ab|bv|b\.v|s\.a|sa|plc|pty|oy|srl|kg)\.?$/i;

/** A maker's name without its company-form suffixes, for lists: "Samsung Electronics Co.,Ltd" → "Samsung Electronics". */
export function shortVendor(v: string | null | undefined) {
  if (!v) return v;
  let s = v.trim();
  for (let prev = ''; prev !== s; ) {
    prev = s;
    s = s.replace(COMPANY_SUFFIX, '').replace(/[\s,.]+$/, '');
  }
  return s || v;
}
