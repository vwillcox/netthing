// App-wide connection state: stored credentials, live status/devices and the event WebSocket.

import Constants from 'expo-constants';
import * as Notifications from 'expo-notifications';
import { AndroidImportance } from 'expo-notifications';
import * as Network from 'expo-network';
import * as SecureStore from 'expo-secure-store';
import { createContext, ReactNode, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { AppState, Platform } from 'react-native';
import { getWifiLink } from '../../modules/wifi-info';
import { AgentEvent, Api, Connection, Device, publicUrl, Status, webUrl } from './api';

const KEY = 'netthing.connection';

const storage = {
  async get(): Promise<string | null> {
    if (Platform.OS === 'web') return globalThis.localStorage?.getItem(KEY) ?? null;
    return SecureStore.getItemAsync(KEY);
  },
  async set(v: string | null) {
    if (Platform.OS === 'web') {
      if (v === null) globalThis.localStorage?.removeItem(KEY);
      else globalThis.localStorage?.setItem(KEY, v);
      return;
    }
    if (v === null) await SecureStore.deleteItemAsync(KEY);
    else await SecureStore.setItemAsync(KEY, v);
  },
};

Notifications.setNotificationHandler({
  handleNotification: async () => ({
    shouldPlaySound: true,
    shouldSetBadge: false,
    shouldShowBanner: true,
    shouldShowList: true,
  }),
});

/**
 * This phone's Expo push token, or null where push isn't available (web, Expo Go, or a build
 * without an EAS project / Firebase config).
 */
async function pushToken(): Promise<string | null> {
  if (Platform.OS === 'web') return null;
  if (Platform.OS === 'android') {
    await Notifications.setNotificationChannelAsync('alerts', {
      name: 'Network alerts',
      importance: AndroidImportance.HIGH,
    });
  }
  const projectId = Constants.expoConfig?.extra?.eas?.projectId ?? Constants.easConfig?.projectId;
  if (!projectId) return null;
  let { granted } = await Notifications.getPermissionsAsync();
  if (!granted) granted = (await Notifications.requestPermissionsAsync()).granted;
  if (!granted) return null;
  return (await Notifications.getExpoPushTokenAsync({ projectId })).data;
}

type AgentCtx = {
  ready: boolean;
  conn: Connection | null;
  api: Api | null;
  status: Status | null;
  devices: Device[];
  error: string | null;
  live: boolean;
  push: boolean;
  lastEvent: AgentEvent | null;
  connect: (c: Connection) => Promise<void>;
  /** Which address is in use, once known. */
  via: 'home' | 'remote' | null;
  disconnect: () => Promise<void>;
  refresh: () => Promise<void>;
};

const Ctx = createContext<AgentCtx | null>(null);

/** How often the phone tells the agent about its own Wi-Fi link while the app is open. */
const SELF_REPORT_MS = 5 * 60_000;

/** Reports this phone's Wi-Fi link to the agent (Android), only when reaching it at home: on
 * another network the same private address could belong to a different device. */
async function reportSelf(api: Api) {
  if (Platform.OS !== 'android' || api.via !== 'home') return;
  const link = await getWifiLink();
  if (!link) return;
  const ip = await Network.getIpAddressAsync();
  await api.reportSelf({
    ip,
    wifi: { standard: link.standard, freq_mhz: link.freqMhz, rssi: link.rssi, link_mbps: link.linkMbps },
    model: link.model,
    os: link.os,
  });
}

export function AgentProvider({ children }: { children: ReactNode }) {
  const [ready, setReady] = useState(false);
  const [conn, setConn] = useState<Connection | null>(null);
  const [status, setStatus] = useState<Status | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [live, setLive] = useState(false);
  const [lastEvent, setLastEvent] = useState<AgentEvent | null>(null);
  // Set once the agent has this phone's push token; it then sends the alerts itself.
  const [push, setPush] = useState<string | null>(null);
  // The WebSocket handler is set up once per connection, so it reads the latest value from here.
  const pushRef = useRef<string | null>(null);
  useEffect(() => {
    pushRef.current = push;
  }, [push]);
  const api = useMemo(() => (conn ? new Api(conn) : null), [conn]);
  // The connection in use, so a late answer from a previous one can't bring it back.
  const current = useRef<Api | null>(null);
  useEffect(() => {
    current.current = api;
  }, [api]);
  const wsRef = useRef<WebSocket | null>(null);
  const reportedAt = useRef(0);

  useEffect(() => {
    storage
      .get()
      .then((s) => s && setConn(JSON.parse(s)))
      .catch(() => {})
      .finally(() => setReady(true));
  }, []);

  useEffect(() => {
    if (!api) return;
    let cancelled = false;
    pushToken()
      .then(async (token) => {
        if (!token) {
          // Local alerts from the live connection still need permission.
          if (Platform.OS !== 'web') await Notifications.requestPermissionsAsync();
          return;
        }
        await api.registerPush(token);
        if (!cancelled) setPush(token);
      })
      .catch((e) => console.warn('push registration failed', e));
    return () => {
      cancelled = true;
      setPush(null);
    };
  }, [api]);

  const refresh = useCallback(async () => {
    if (!api) return;
    return Promise.all([api.status(), api.devices()]).then(
      ([s, d]) => {
        if (current.current !== api) return;
        setStatus(s);
        setDevices(d);
        setError(null);
        if (Date.now() - reportedAt.current > SELF_REPORT_MS) {
          reportedAt.current = Date.now();
          reportSelf(api).catch(() => {});
        }
        // Learn (or forget) the agent's public address so the app keeps working away from home.
        const remote = publicUrl(s.agent.public_url);
        if (conn && remote !== (conn.remote ?? null)) {
          const next = { ...conn, remote };
          storage.set(JSON.stringify(next)).catch(() => {});
          setConn(next);
        }
      },
      (e) => {
        if (current.current === api) setError((e as Error).message);
      },
    );
  }, [api, conn]);

  // Poll status while the app is in the foreground; the WebSocket triggers immediate refreshes.
  useEffect(() => {
    if (!api) return;
    const first = setTimeout(refresh, 0);
    const timer = setInterval(() => {
      if (AppState.currentState === 'active') refresh();
    }, 10000);
    // Coming back to the app may mean a different network (home Wi-Fi vs mobile data).
    const sub = AppState.addEventListener('change', (s) => {
      if (s !== 'active') return;
      api.repick();
      refresh();
    });
    // So may a change while it's open. Any change counts: two Wi-Fi networks look the same here.
    const net = Network.addNetworkStateListener(() => api.repick());
    return () => {
      clearTimeout(first);
      clearInterval(timer);
      sub.remove();
      net.remove();
    };
  }, [api, refresh]);

  useEffect(() => {
    if (!api) return;
    let closed = false;
    let retry: ReturnType<typeof setTimeout> | undefined;
    const open = async () => {
      try {
        const target = await api.ws(Platform.OS !== 'web');
        if (!closed) listen(target);
      } catch {
        // No address will do right now; refresh() shows why.
        if (!closed) retry = setTimeout(open, 5000);
      }
    };
    const listen = (target: Awaited<ReturnType<Api['ws']>>) => {
      // React Native's WebSocket takes headers as a third argument; the DOM typings don't know it.
      const ws = target.headers
        ? new (WebSocket as unknown as new (u: string, p: null, o: { headers: Record<string, string> }) => WebSocket)(target.url, null, {
            headers: target.headers,
          })
        : new WebSocket(target.url);
      wsRef.current = ws;
      ws.onopen = () => setLive(true);
      ws.onmessage = (m) => {
        if (closed) return;
        let ev: AgentEvent | null;
        try {
          ev = JSON.parse(String(m.data));
        } catch {
          return;
        }
        if (!ev || typeof ev !== 'object') return;
        setLastEvent(ev);
        refresh();
        // Without push, show the agent's alerts locally while the app is running.
        if (ev.alert && Platform.OS !== 'web' && !pushRef.current) {
          Notifications.scheduleNotificationAsync({
            content: { title: ev.alert, body: ev.message, data: { device_id: ev.device_id } },
            trigger: null,
          }).catch(() => {});
        }
      };
      ws.onclose = () => {
        // The next connection may already be live.
        if (closed) return;
        setLive(false);
        api.repick();
        retry = setTimeout(open, 5000);
      };
      ws.onerror = () => ws.close();
    };
    open();
    return () => {
      closed = true;
      setLive(false);
      clearTimeout(retry);
      wsRef.current?.close();
    };
  }, [api, refresh]);

  const connect = useCallback(async (c: Connection) => {
    const typed = c.url.trim();
    const url = webUrl(/^https?:\/\//i.test(typed) ? typed : `http://${typed}`);
    if (!url) throw new Error('That is not a valid agent address');
    const normalized = { url, token: c.token.trim(), remote: publicUrl(c.remote) };
    await new Api(normalized).status(); // throws if unreachable, not proven to be the agent, or bad token
    const previous = current.current;
    current.current = null;
    try {
      await storage.set(JSON.stringify(normalized));
    } catch (e) {
      current.current = previous;
      throw e;
    }
    setConn(normalized);
  }, []);

  const disconnect = useCallback(async () => {
    if (api && push) await api.unregisterPush(push).catch(() => {});
    current.current = null;
    await storage.set(null);
    setConn(null);
    setStatus(null);
    setDevices([]);
  }, [api, push]);

  const value: AgentCtx = {
    ready,
    conn,
    api,
    status,
    devices,
    error,
    live,
    push: !!push,
    lastEvent,
    connect,
    via: api?.via ?? null,
    disconnect,
    refresh,
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAgent() {
  const c = useContext(Ctx);
  if (!c) throw new Error('useAgent outside AgentProvider');
  return c;
}

/** Same as useAgent but asserts we're paired (screens behind the pairing gate). */
export function useApi() {
  const c = useAgent();
  if (!c.api) throw new Error('not connected');
  return { ...c, api: c.api };
}
