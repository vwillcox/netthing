import { router, Stack, useLocalSearchParams } from 'expo-router';
import { useEffect, useState } from 'react';
import { Alert, Pressable, View } from 'react-native';
import { useApi } from '../../lib/agent';
import { AgentEvent, Device, PortResult, Presence } from '../../lib/api';
import { Timeline } from '../../lib/charts';
import { signalLabel, speedLabel, wifiStandardLong } from '../../lib/format';
import { ago, Button, Card, Chip, deviceName, Dot, Input, KIND_ICONS, KindMark, KV, Row, Screen, T, Toggle, useTheme } from '../../lib/ui';

// Internal or shown elsewhere on this screen (the Connection card).
const HIDDEN_INFO = new Set([
  'pk', 'fex', 'gid', 'pi', 'psi', 'this_device', 'gateway', 'kind_hint',
  'link_medium', 'link_speed_mbps', 'link_source', 'lldp_uplink',
  'wifi_rssi', 'wifi_ssid', 'wifi_standard', 'wifi_band', 'wifi_channel', 'wifi_link_mbps', 'wifi_source',
]);

const CONFIDENCE: Record<string, string> = { reported: 'reported', inferred: 'inferred', likely: 'likely' };

export default function DeviceScreen() {
  const { id } = useLocalSearchParams<{ id: string }>();
  const { api, refresh } = useApi();
  const t = useTheme();
  const [d, setD] = useState<Device | null>(null);
  const [events, setEvents] = useState<AgentEvent[]>([]);
  const [name, setName] = useState('');
  const [notes, setNotes] = useState('');
  const [kind, setKind] = useState<string | null>(null);
  const [ports, setPorts] = useState<PortResult[] | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [showKinds, setShowKinds] = useState(false);
  const [presence, setPresence] = useState<Presence | null>(null);
  const [hours, setHours] = useState(24);

  useEffect(() => {
    api.presence(id, hours).then(setPresence).catch(() => setPresence(null));
  }, [api, id, hours]);

  useEffect(() => {
    Promise.all([api.device(id), api.events(30, id)])
      .then(([dev, ev]) => {
        setD(dev);
        setEvents(ev);
        setName(dev.custom_name ?? '');
        setNotes(dev.notes ?? '');
        setKind(dev.custom_kind);
      })
      .catch((e) => Alert.alert('Device', (e as Error).message));
  }, [api, id]);

  if (!d) return <Screen><T muted>Loading…</T></Screen>;

  const run = async (label: string, fn: () => Promise<void>) => {
    setBusy(label);
    try {
      await fn();
    } catch (e) {
      Alert.alert(label, (e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const save = (patch: Parameters<typeof api.updateDevice>[1]) =>
    run('Save', async () => {
      setD(await api.updateDevice(d.id, patch));
      refresh();
    });

  const forget = () =>
    Alert.alert('Forget device', 'Remove this device from the inventory? It will reappear as new if seen again.', [
      { text: 'Cancel', style: 'cancel' },
      {
        text: 'Forget',
        style: 'destructive',
        onPress: () =>
          run('Forget', async () => {
            await api.deleteDevice(d.id);
            refresh();
            router.back();
          }),
      },
    ]);

  const info = Object.entries(d.info).filter(([k]) => !HIDDEN_INFO.has(k));
  return (
    <Screen>
      <Stack.Screen options={{ title: deviceName(d) }} />
      <Card>
        <Row style={{ flexWrap: 'nowrap' }}>
          <KindMark kind={d.kind} size={40} />
          <View style={{ flex: 1 }}>
            <T bold size={18}>{deviceName(d)}</T>
            <Row style={{ gap: 6 }}>
              <Dot on={d.online} />
              <T muted size={13}>{d.online ? 'Online' : `Offline · last seen ${ago(d.last_seen)}`}</T>
            </Row>
          </View>
        </Row>
        <KV
          rows={[
            ['IP address', d.ip ?? '–'],
            ...(d.network ? [['Network', d.network] as [string, string]] : []),
            ['MAC address', d.mac ?? '–'],
            ['Vendor', d.vendor ?? '–'],
            ['Hostname', d.hostname ?? '–'],
            ['Type', d.kind.replace('_', ' ')],
            ['Model', d.model ?? '–'],
            ['OS', d.os ?? '–'],
            ['Latency', d.latency_ms != null ? `${d.latency_ms.toFixed(1)} ms` : '–'],
            ...(d.ipv6.length ? [['IPv6', d.ipv6.join('\n')] as [string, string]] : []),
            ['First seen', new Date(d.first_seen).toLocaleString()],
            ['Open ports', d.open_ports.length ? d.open_ports.join(', ') : 'none detected'],
          ]}
        />
      </Card>

      <ConnectionCard d={d} />

      {presence && (
        <Card>
          <Row style={{ justifyContent: 'space-between' }}>
            <T bold>Online over time</T>
            <Row style={{ gap: 6 }}>
              <Chip label="24 h" active={hours === 24} onPress={() => setHours(24)} />
              <Chip label="7 days" active={hours === 168} onPress={() => setHours(168)} />
            </Row>
          </Row>
          <Timeline
            spans={presence.segments}
            colors={{ online: t.ok, offline: t.bad, unknown: t.muted, unseen: t.line }}
            labels={{ online: 'online', offline: 'offline', unknown: 'not recorded', unseen: 'not yet seen' }}
          />
          {presence.uptime_pct != null && <T muted size={13}>Online {presence.uptime_pct.toFixed(presence.uptime_pct < 99.95 ? 1 : 0)}% of the recorded time</T>}
        </Card>
      )}

      <Row>
        <Button title="Full port scan" secondary busy={busy === 'ports'} onPress={() => run('ports', async () => setPorts((await api.devicePorts(d.id)).ports))} />
        {d.mac && <Button title="Wake (WoL)" secondary busy={busy === 'wake'} onPress={() => run('wake', async () => { await api.wake(d.id); Alert.alert('Wake on LAN', 'Magic packet sent'); })} />}
        {d.ip && <Button title="Ping" secondary onPress={() => router.push({ pathname: '/tools', params: { tool: 'ping', host: d.ip! } })} />}
      </Row>
      {ports && (
        <Card>
          <T bold>Open ports</T>
          {ports.length === 0 && <T muted>No open ports found</T>}
          {ports.map((p) => (
            <T key={p.port} mono>{`${String(p.port).padStart(5)}/tcp  ${p.service}${p.banner ? '  ' + p.banner : ''}`}</T>
          ))}
        </Card>
      )}

      <Card>
        <T bold>Customise</T>
        <Input placeholder="Custom name" value={name} onChangeText={setName} />
        <Pressable onPress={() => setShowKinds(!showKinds)}>
          <T style={{ color: t.accent }}>Type: {kind ? `${KIND_ICONS[kind]} ${kind.replace('_', ' ')}` : `auto (${d.kind.replace('_', ' ')})`} ▾</T>
        </Pressable>
        {showKinds && (
          <Row>
            {[null, ...Object.keys(KIND_ICONS)].map((k) => (
              <Chip
                key={k ?? 'auto'}
                label={k ? `${KIND_ICONS[k]} ${k.replace('_', ' ')}` : 'auto'}
                active={kind === k}
                onPress={() => { setKind(k); setShowKinds(false); }}
              />
            ))}
          </Row>
        )}
        <Input placeholder="Notes" value={notes} onChangeText={setNotes} multiline />
        <Button title="Save" busy={busy === 'Save'} onPress={() => save({ custom_name: name, custom_kind: kind ?? '', notes })} />
        <Row style={{ justifyContent: 'space-between' }}>
          <T>Known / trusted device</T>
          <Toggle value={d.known} onValueChange={(v) => save({ known: v })} />
        </Row>
        <Row style={{ justifyContent: 'space-between' }}>
          <T>Alert when online / offline</T>
          <Toggle value={d.watch} onValueChange={(v) => save({ watch: v })} />
        </Row>
      </Card>

      {d.services.length > 0 && (
        <Card>
          <T bold>Services</T>
          {d.services.map((s) => <T key={s} size={13}>• {s}</T>)}
        </Card>
      )}

      {info.length > 0 && (
        <Card>
          <T bold>Discovery details</T>
          {info.map(([k, v]) => (
            <Row key={k} style={{ flexWrap: 'nowrap', alignItems: 'flex-start' }}>
              <T muted size={13} style={{ width: 110 }}>{k}</T>
              <T size={13} style={{ flex: 1 }}>{v}</T>
            </Row>
          ))}
        </Card>
      )}

      <Card>
        <T bold>History</T>
        {events.length === 0 && <T muted>No events</T>}
        {events.map((e) => (
          <View key={e.id}>
            <T muted size={12}>{new Date(e.ts).toLocaleString()}</T>
            <T size={14}>{e.message}</T>
          </View>
        ))}
      </Card>
      <Button title="Forget device" danger onPress={forget} />
    </Screen>
  );
}

function ConnectionCard({ d }: { d: Device }) {
  const c = d.connection;
  if (!c) {
    return (
      <Card>
        <T bold>Connection</T>
        <T muted size={13}>
          {"Not known yet. The agent works it out from the device's own reports, its hardware, or a few scans of ping timing."}
        </T>
      </Card>
    );
  }
  const rows: [string, string][] = [];
  const speed = speedLabel(c.speed_mbps);
  if (speed) rows.push([c.medium === 'wired' ? 'Link speed' : 'Link rate', speed]);
  const standard = wifiStandardLong(c.wifi_standard, c.band);
  if (standard) rows.push(['Standard', standard]);
  if (c.band || c.channel) rows.push(['Band', [c.band, c.channel != null ? `channel ${c.channel}` : null].filter(Boolean).join(', ')]);
  const signal = signalLabel(c.signal_dbm);
  if (signal) rows.push(['Signal', signal]);
  if (c.ssid) rows.push(['Network', c.ssid]);
  if (c.uplink) rows.push(['Plugged into', c.uplink]);
  return (
    <Card>
      <Row style={{ justifyContent: 'space-between' }}>
        <T bold>{c.medium === 'wired' ? '🔌 Wired' : '📶 Wi-Fi'}</T>
        <T muted size={12}>{CONFIDENCE[c.confidence]}</T>
      </Row>
      <T muted size={13}>{c.reason[0].toUpperCase() + c.reason.slice(1)}.</T>
      {rows.length > 0 && <KV rows={rows} />}
    </Card>
  );
}
