// Types and HTTP client for the netthing agent REST API.

import { expectedProof, newNonce } from './proof';

export type Device = {
  id: string;
  mac: string | null;
  ip: string | null;
  hostname: string | null;
  vendor: string | null;
  kind: string;
  model: string | null;
  os: string | null;
  custom_name: string | null;
  custom_kind: string | null;
  notes: string | null;
  online: boolean;
  known: boolean;
  watch: boolean;
  first_seen: string;
  last_seen: string;
  latency_ms: number | null;
  open_ports: number[];
  services: string[];
  info: Record<string, string>;
  latency_samples: number[];
  connection: DeviceLink | null;
  ipv6: string[];
  /** The network it was last seen on ("192.168.20.0/24"). */
  network: string | null;
};

/** How a device reaches the network, as the agent worked it out. */
export type DeviceLink = {
  medium: 'wifi' | 'wired';
  /** reported: the device, SNMP or the agent says so; inferred: hardware or MAC facts; likely: ping timing. */
  confidence: 'reported' | 'inferred' | 'likely';
  reason: string;
  speed_mbps: number | null;
  /** 4 (802.11n) to 7 (802.11be); 0 for older. */
  wifi_standard: number | null;
  band: string | null;
  channel: number | null;
  signal_dbm: number | null;
  ssid: string | null;
  uplink: string | null;
};

export type AgentEvent = {
  id: number;
  ts: string;
  kind: string;
  device_id: string | null;
  message: string;
  /** Notification title when the agent's alert settings make this live event an alert. */
  alert?: string;
};

export type InternetInfo = {
  public_ip: string | null;
  isp: string | null;
  org: string | null;
  city: string | null;
  region: string | null;
  country: string | null;
  online: boolean;
  latency_ms: number | null;
};

export type ScannedNetwork = {
  cidr: string;
  /** lan: the agent's own; attached: another of its interfaces; routed: behind the router. */
  kind: 'lan' | 'attached' | 'routed';
  /** The interface, or "configured" / "discovered" for routed networks. */
  via: string;
  online: number;
};

export type Status = {
  agent: { name: string; version: string; os: string; arch: string; oui_entries: number; public_url?: string | null };
  scan: {
    running: boolean;
    phase: string;
    last_scan: string | null;
    last_duration_secs: number | null;
    devices_found: number;
    method: string;
    /** The networks the last scan covered, the agent's own first. */
    networks?: ScannedNetwork[];
  };
  network: {
    interface: string;
    local_ip: string;
    cidr: string;
    mac: string | null;
    gateway_ip: string | null;
    gateway_mac: string | null;
    dns_servers: string[];
    link_speed_mbps: number | null;
  } | null;
  internet: InternetInfo;
  counts: { total: number; online: number; unknown: number };
  schedule?: { quiet_now: boolean; push_phones: number };
};

export type SpeedTest = {
  ts: string;
  download_mbps: number;
  upload_mbps: number;
  latency_ms: number;
  jitter_ms: number;
  server: string;
  loaded_latency_ms?: number | null;
};

export type WifiNetwork = {
  /** Null where the agent's OS doesn't report it (macOS). */
  bssid: string | null;
  ssid: string | null;
  /** The agent's OS hid the name from it (recent macOS, without Location Services). */
  name_withheld?: boolean;
  freq_mhz: number;
  band: string | null;
  channel: number | null;
  width_mhz: number | null;
  standard: number;
  signal_dbm: number | null;
  security: string;
  stations: number | null;
  utilisation_pct: number | null;
  seen_at: string | null;
  yours: boolean;
};

export type WifiScan =
  | { available: true; scan: { interface: string; scanned_at: string; networks: WifiNetwork[] } }
  | { available: false; reason: string };

/** A Bluetooth device the agent's own radio heard. */
export type BluetoothDevice = {
  address: string;
  /** The device changes this address every so often, so it may be listed twice. */
  random_address: boolean;
  name: string | null;
  /** A device kind, or one of headphones, input, tracker, health, sensor, beacon. */
  kind: string | null;
  maker: string | null;
  services: string[];
  signal_dbm: number | null;
  paired: boolean;
  connected: boolean;
  /** The LAN device whose MAC is next to this address: most likely the same gadget. */
  same_as: { id: string; name: string } | null;
};

export type BluetoothScan =
  | { available: true; scan: { adapter: string; scanned_at: string; devices: BluetoothDevice[] } }
  | { available: false; reason: string };

export type PortMapping = {
  protocol: string;
  external_port: number;
  internal_client: string;
  internal_port: number;
  enabled: boolean;
  description: string | null;
  remote_host: string | null;
  lease_secs: number;
};

export type Upnp =
  | {
      available: true;
      gateway: {
        external_ip: string | null;
        status: string | null;
        uptime_secs: number | null;
        access_type: string | null;
        max_up_bps: number | null;
        max_down_bps: number | null;
        mappings: PortMapping[];
      };
    }
  | { available: false; reason: string };

export type Quality = {
  checks: number;
  avg_ms: number | null;
  p95_ms: number | null;
  jitter_ms: number | null;
  loss_pct: number;
  buckets: { ts: string; checks: number; avg_ms: number | null; max_ms: number | null; loss_pct: number }[];
};

export type Presence = {
  from: string;
  to: string;
  segments: { from: string; to: string; state: 'online' | 'offline' | 'unknown' | 'unseen' }[];
  uptime_pct: number | null;
};

export type SelfReport = {
  ip: string;
  wifi?: { standard: number | null; freq_mhz: number | null; rssi: number | null; link_mbps: number | null };
  model?: string;
  os?: string;
};

export type PortResult = { port: number; service: string; banner: string | null };
export type PingResult = {
  host: string;
  sent: number;
  received: number;
  min_ms: number | null;
  avg_ms: number | null;
  max_ms: number | null;
  samples: (number | null)[];
};
export type Hop = { ttl: number; host: string | null; rtt_ms: number | null };
export type Finding = { severity: 'high' | 'medium' | 'low' | 'info'; title: string; detail: string };
export type Settings = Record<string, unknown>;

/** `url` is the agent's home-network address; `remote`, if any, its public (reverse proxy) one. */
export type Connection = { url: string; token: string; remote?: string | null };

const trimSlash = (u: string) => u.replace(/\/$/, '');

/** `u` tidied up if it's an http(s) address the app can use as a base, else null. */
export function webUrl(u: unknown): string | null {
  if (typeof u !== 'string') return null;
  try {
    const p = new URL(u.trim());
    // A user name could pass for the address: http://192.168.1.20:7878@evil.example.
    if (!/^https?:$/.test(p.protocol) || !p.hostname || p.username || p.password || p.search || p.hash) return null;
    return trimSlash(p.href);
  } catch {
    return null;
  }
}

/** The same for an agent's public address, which must be https: the token crosses the internet to it. */
export function publicUrl(u: unknown): string | null {
  const url = webUrl(u);
  return url?.startsWith('https://') ? url : null;
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Runs `fn` with a signal that aborts it after `ms`. */
async function withTimeout<T>(ms: number, fn: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fn(ctrl.signal);
  } catch (e) {
    // Only the timer aborts. Expo's fetch doesn't call its error AbortError, so go by the signal.
    throw ctrl.signal.aborted ? new ApiError('Request timed out', 0) : e;
  } finally {
    clearTimeout(timer);
  }
}

/** True if an agent answers at `base` within `ms`. */
function healthy(base: string, ms: number): Promise<boolean> {
  return withTimeout(ms, async (signal) => {
    const res = await fetch(base + '/health', { signal });
    return res.ok && (await res.text()).trim() === 'ok';
  }).catch(() => false);
}

/**
 * Null if `base` may be sent the token, else why not. TLS vouches for https:// addresses. Over plain
 * HTTP anything can have the agent's address on another network, so it has to prove it knows the token.
 */
async function verify(base: string, token: string, ms: number): Promise<ApiError | null> {
  if (/^https:/i.test(base)) return (await healthy(base, ms)) ? null : new ApiError(`Cannot reach agent at ${base}`, 0);
  try {
    return await withTimeout(ms, async (signal) => {
      const nonce = newNonce();
      // Not following redirects: an impostor could point this at the real agent.
      const res = await fetch(`${base}/health/proof?nonce=${nonce}`, { signal, redirect: 'error' });
      if (res.status === 404) return new ApiError(`The agent at ${base} is too old to prove its identity. Update the agent, then try again.`, 0);
      if (res.status === 403)
        return new ApiError(`The agent at ${base} only accepts plain http:// on its home network. Use its https:// address instead.`, 0);
      const body = await res.json().catch(() => null);
      if (signal.aborted) return new ApiError('Request timed out', 0);
      if (res.ok && body?.proof === expectedProof(token, nonce)) return null;
      return new ApiError(`${base} could not prove it is your agent: the token is wrong, or another machine has that address on this network. The token was not sent.`, 0);
    });
  } catch (e) {
    return e instanceof ApiError ? e : new ApiError('Cannot reach agent: ' + (e as Error).message, 0);
  }
}

/** The first base whose check passes, or null when none does. */
function firstHealthy(checks: [string, Promise<boolean>][]): Promise<string | null> {
  return new Promise((resolve) => {
    let pending = checks.length;
    for (const [base, check] of checks) {
      check.then((ok) => {
        if (ok) resolve(base);
        else if (--pending === 0) resolve(null);
      });
    }
  });
}

export class ApiError extends Error {
  constructor(message: string, public status: number) {
    super(message);
  }
}

export class Api {
  private bases: string[];
  private active: string | null = null;
  private picking: Promise<string> | null = null;

  constructor(private conn: Connection) {
    this.bases = [conn.url, publicUrl(conn.remote)].filter((u): u is string => !!u).map(trimSlash);
  }

  /** The address in use, checked: home if it answers, otherwise the public one. Throws if neither will do. */
  private async base(): Promise<string> {
    while (!this.active) {
      const picking = (this.picking ??= this.pick());
      try {
        const pick = await picking;
        // Unless repick() came in meanwhile: this check may have been made on the previous network.
        if (this.picking === picking) this.active = pick;
      } finally {
        if (this.picking === picking) this.picking = null;
      }
    }
    return this.active;
  }

  private async pick(): Promise<string> {
    const [homeUrl, remoteUrl] = this.bases;
    // Nothing to choose between, and TLS does the checking.
    if (!remoteUrl && /^https:/i.test(homeUrl)) return homeUrl;
    const verified = verify(homeUrl, this.conn.token, 5000);
    if (remoteUrl) {
      const home = verified.then((e) => e === null);
      const remote = healthy(remoteUrl, 5000);
      // Prefer home, but don't sit out its timeout on mobile data once the public address answers.
      if (await Promise.race([home, sleep(300).then(() => false)])) return homeUrl;
      const pick = await firstHealthy([
        [homeUrl, home],
        [remoteUrl, remote],
      ]);
      if (pick) return pick;
    }
    // Neither will do: the next request tries again; report what was wrong with home.
    const error = await verified;
    if (error) throw error;
    return homeUrl;
  }

  /** Forget which address works (the phone may have changed networks); the next request re-checks. */
  repick() {
    this.active = null;
    this.picking = null;
  }

  /** 'home' or 'remote' once a request has gone through, else null. */
  get via(): 'home' | 'remote' | null {
    return this.active === null ? null : this.active === this.bases[0] ? 'home' : 'remote';
  }

  private async req<T>(path: string, init: RequestInit = {}, timeoutMs = 15000): Promise<T> {
    const base = await this.base();
    try {
      return await this.reqAt<T>(base, path, init, timeoutMs);
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 0) throw e;
      // Unreachable, maybe on another network now: check again before the token goes out again.
      if (this.active === base) this.repick();
      if (this.bases.length < 2) throw e;
      // Try the other address once, e.g. after walking out of Wi-Fi range.
      const next = await this.base();
      if (next === base) throw e;
      return this.reqAt<T>(next, path, init, timeoutMs);
    }
  }

  private async reqAt<T>(base: string, path: string, init: RequestInit, timeoutMs: number): Promise<T> {
    try {
      return await withTimeout(timeoutMs, async (signal) => {
        const res = await fetch(base + '/api' + path, {
          ...init,
          signal,
          headers: {
            Authorization: `Bearer ${this.conn.token}`,
            'Content-Type': 'application/json',
          },
        });
        if (res.status === 204) return undefined as T;
        const body = await res.json().catch(() => undefined);
        if (!res.ok) throw new ApiError(body?.error ?? `HTTP ${res.status}`, res.status);
        // Cut off, or a page from something in between; screens expect the real thing.
        if (body === undefined) throw new ApiError('Unexpected reply from the agent', res.status);
        return body as T;
      });
    } catch (e) {
      if (e instanceof ApiError) throw e;
      throw new ApiError('Cannot reach agent: ' + (e as Error).message, 0);
    }
  }

  private post<T>(path: string, body: unknown = {}, timeoutMs?: number) {
    return this.req<T>(path, { method: 'POST', body: JSON.stringify(body) }, timeoutMs);
  }

  status = () => this.req<Status>('/status');
  scan = () => this.post<{ started: boolean }>('/scan');
  devices = () => this.req<Device[]>('/devices');
  device = (id: string) => this.req<Device>(`/devices/${encodeURIComponent(id)}`);
  updateDevice = (id: string, patch: Partial<Pick<Device, 'custom_name' | 'custom_kind' | 'notes' | 'known' | 'watch'>>) =>
    this.req<Device>(`/devices/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(patch) });
  deleteDevice = (id: string) => this.req<void>(`/devices/${encodeURIComponent(id)}`, { method: 'DELETE' });
  ackAll = () => this.post<{ acknowledged: number }>('/devices/ack-all');
  wake = (id: string) => this.post<{ sent: boolean }>(`/devices/${encodeURIComponent(id)}/wake`);
  devicePorts = (id: string) =>
    this.post<{ ip: string; ports: PortResult[] }>(`/devices/${encodeURIComponent(id)}/ports`, {}, 60000);
  events = (limit = 100, device?: string) =>
    this.req<AgentEvent[]>(`/events?limit=${limit}${device ? '&device=' + encodeURIComponent(device) : ''}`);
  internet = () => this.req<InternetInfo>('/internet');
  speedtest = () => this.post<SpeedTest>('/speedtest', {}, 90000);
  speedtests = () => this.req<SpeedTest[]>('/speedtests');
  security = () => this.req<Finding[]>('/security');
  settings = () => this.req<Settings>('/settings');
  saveSettings = (s: Settings) => this.req<Settings>('/settings', { method: 'PUT', body: JSON.stringify(s) });
  ping = (host: string, count = 5) => this.post<PingResult>('/tools/ping', { host, count }, 60000);
  traceroute = (host: string) => this.post<Hop[]>('/tools/traceroute', { host }, 90000);
  portscan = (host: string) => this.post<{ ip: string; ports: PortResult[] }>('/tools/portscan', { host }, 90000);
  dns = (host: string) => this.post<Record<string, unknown>>('/tools/dns', { host });
  wol = (mac: string) => this.post<{ sent: boolean }>('/tools/wol', { mac });
  wifi = () => this.req<WifiScan>('/wifi');
  bluetooth = () => this.req<BluetoothScan>('/bluetooth');
  upnp = () => this.req<Upnp>('/upnp');
  internetHistory = (hours = 24) => this.req<Quality>(`/internet/history?hours=${hours}`);
  presence = (id: string, hours = 24) => this.req<Presence>(`/devices/${encodeURIComponent(id)}/presence?hours=${hours}`);
  reportSelf = (r: SelfReport) => this.post<Device>('/devices/self', r);
  registerPush = (token: string) => this.post<{ registered: boolean }>('/push', { token });
  unregisterPush = (token: string) => this.req<{ removed: boolean }>('/push', { method: 'DELETE', body: JSON.stringify({ token }) });

  /**
   * Where to open the event WebSocket. Native apps send the token as a header so it stays out of
   * reverse proxy access logs; browsers can't set WebSocket headers, so the web build uses ?token=.
   */
  async ws(withHeader: boolean): Promise<{ url: string; headers?: Record<string, string> }> {
    const url = (await this.base()).replace(/^http/i, 'ws') + '/api/ws';
    if (withHeader) return { url, headers: { Authorization: `Bearer ${this.conn.token}` } };
    return { url: url + '?token=' + encodeURIComponent(this.conn.token) };
  }
}

/** Parses `netthing://pair?url=...&token=...` (QR code / deep link). */
export function parsePairingLink(data: string): Connection | null {
  const m = data.match(/^netthing:\/\/pair\?(.*)$/);
  if (!m) return null;
  const params: Record<string, string> = {};
  try {
    for (const kv of m[1].split('&')) {
      const [k, ...rest] = kv.split('=');
      params[k] = decodeURIComponent(rest.join('='));
    }
  } catch {
    return null; // malformed percent-encoding
  }
  return pairing(params);
}

/** The connection a pairing link's parameters describe, or null if they don't make one. */
export function pairing(params: { url?: unknown; token?: unknown; remote?: unknown }): Connection | null {
  const url = webUrl(params.url);
  const token = typeof params.token === 'string' ? params.token.trim() : '';
  return url && token ? { url, token, remote: publicUrl(params.remote) } : null;
}

/** Probes the phone's /24 for agents answering on the default port. */
export async function discoverAgents(phoneIp: string, port = 7878): Promise<string[]> {
  const parts = phoneIp.split('.');
  // Private networks only: browsers give the public address, whose neighbours are strangers.
  if (parts.length !== 4 || !/^(10|192\.168|172\.(1[6-9]|2\d|3[01]))\./.test(phoneIp)) return [];
  const base = parts.slice(0, 3).join('.');
  const found: string[] = [];
  const probe = async (i: number) => {
    const url = `http://${base}.${i}:${port}`;
    if (await healthy(url, 1500)) found.push(url);
  };
  // Batches keep the number of simultaneous sockets reasonable on phones.
  for (let start = 1; start < 255; start += 64) {
    await Promise.all(Array.from({ length: Math.min(64, 255 - start) }, (_, k) => probe(start + k)));
  }
  return found;
}
