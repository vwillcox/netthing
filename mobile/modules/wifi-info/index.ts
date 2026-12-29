// The phone's own Wi-Fi link (Android only; null elsewhere or when not on Wi-Fi).
import { requireOptionalNativeModule } from 'expo';

type Raw = {
  standard: number | null;
  frequency: number;
  rssi: number;
  linkSpeed: number;
  rxLinkSpeed: number | null;
  txLinkSpeed: number | null;
  model: string;
  os: string;
};

export type WifiLink = {
  /** 4 (802.11n) to 7 (802.11be); 0 for older standards. */
  standard: number | null;
  freqMhz: number | null;
  rssi: number | null;
  /** The best of the link, receive and transmit rates, in Mbit/s. */
  linkMbps: number | null;
  model: string;
  os: string;
};

const native = requireOptionalNativeModule<{ get(): Promise<Raw | null> }>('WifiInfo');

// Android's WIFI_STANDARD_* constants to Wi-Fi generations; 11ad (WiGig, 7) isn't one.
const GENERATION: Record<number, number> = { 1: 0, 4: 4, 5: 5, 6: 6, 8: 7 };

export async function getWifiLink(): Promise<WifiLink | null> {
  const raw = await native?.get();
  if (!raw) return null;
  const rates = [raw.linkSpeed, raw.rxLinkSpeed, raw.txLinkSpeed].filter((r): r is number => r != null && r > 0);
  return {
    standard: raw.standard != null ? (GENERATION[raw.standard] ?? null) : null,
    freqMhz: raw.frequency > 0 ? raw.frequency : null,
    // -127 means "unknown".
    rssi: raw.rssi > -127 ? raw.rssi : null,
    linkMbps: rates.length ? Math.max(...rates) : null,
    model: raw.model,
    os: raw.os,
  };
}
