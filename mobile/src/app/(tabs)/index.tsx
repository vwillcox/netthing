import { router, Stack } from 'expo-router';
import { useMemo, useState } from 'react';
import { Alert, Pressable, View } from 'react-native';
import { useApi } from '../../lib/agent';
import { Device } from '../../lib/api';
import { connectionShort, shortVendor } from '../../lib/format';
import { ago, Badge, Button, Card, Chip, deviceName, Dot, Input, KindMark, Row, Screen, SectionBar, Stat, T, useTheme } from '../../lib/ui';

type Filter = 'all' | 'online' | 'offline' | 'new';

export default function Devices() {
  const { api, status, devices, refresh, error, live } = useApi();
  const t = useTheme();
  const [q, setQ] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const [refreshing, setRefreshing] = useState(false);

  const list = useMemo(() => {
    const needle = q.toLowerCase();
    return devices.filter((d) => {
      if (filter === 'online' && !d.online) return false;
      if (filter === 'offline' && d.online) return false;
      if (filter === 'new' && d.known) return false;
      return !needle || [deviceName(d), d.ip, d.mac, d.vendor, d.hostname, d.kind, d.network].join(' ').toLowerCase().includes(needle);
    });
  }, [devices, q, filter]);

  // One section per network when the agent scans several, its own first. Devices on a network
  // no longer scanned (or from before networks were noted) go with its own.
  const networks = useMemo(() => status?.scan.networks ?? [], [status]);
  const sections = useMemo(() => {
    const total = list.length === devices.length ? `${devices.length} devices` : `${list.length} of ${devices.length} devices`;
    if (networks.length < 2) return [{ key: 'all', label: total, devices: list }];
    const home = (d: Device) => (networks.some((n) => n.cidr === d.network) ? d.network : networks[0].cidr);
    return networks
      .map((n) => {
        const members = list.filter((d) => home(d) === n.cidr);
        return { key: n.cidr, label: `${n.cidr}${n.kind === 'routed' ? ' · via router' : ''} · ${members.length}`, devices: members };
      })
      .filter((g) => g.devices.length > 0);
  }, [list, devices, networks]);

  const scan = async () => {
    try {
      await api.scan();
      refresh();
    } catch (e) {
      Alert.alert('Scan', (e as Error).message);
    }
  };

  const onRefresh = async () => {
    setRefreshing(true);
    await refresh();
    setRefreshing(false);
  };

  const s = status?.scan;
  return (
    <Screen refreshing={refreshing} onRefresh={onRefresh}>
      <Stack.Screen options={{ title: 'Devices' }} />
      {error && (
        <Card style={{ borderColor: t.bad, borderLeftColor: t.bad }}>
          <T style={{ color: t.bad }}>{error}</T>
        </Card>
      )}
      <Card>
        <Row>
          <View style={{ flex: 1 }}>
            <T bold>
              {status?.network?.cidr ?? '…'}
              {networks.length > 1 ? ` + ${networks.length - 1} more` : ''} {status?.internet.online === false ? '· 🔴 Internet down' : ''}
            </T>
            <T muted size={13}>
              {s?.running ? `Scanning: ${s.phase}…` : s?.last_scan ? `Last scan ${ago(s.last_scan)}` : 'No scan yet'}
              {live ? ' · live' : ''}
            </T>
          </View>
          <Button title={s?.running ? 'Scanning' : 'Scan'} onPress={scan} busy={s?.running} />
        </Row>
      </Card>
      <Row>
        <Stat value={status?.counts.online ?? '–'} label="Online" />
        <Stat value={status?.counts.unknown ?? '–'} label="Unrecognised" />
      </Row>
      <Input placeholder="Search name, IP, MAC, vendor…" value={q} onChangeText={setQ} />
      <Row>
        {(['all', 'online', 'offline', 'new'] as Filter[]).map((f) => (
          <Chip key={f} label={f[0].toUpperCase() + f.slice(1)} active={filter === f} onPress={() => setFilter(f)} />
        ))}
      </Row>
      {sections.map((g) => (
        <View key={g.key} style={{ gap: 12 }}>
          <SectionBar label={g.label} />
          <View style={{ gap: t.lcars ? 10 : 12 }}>
            {g.devices.map((d) => (
              <DeviceRow key={d.id} d={d} />
            ))}
          </View>
        </View>
      ))}
      {list.length === 0 && <T muted>No devices match.</T>}
    </Screen>
  );
}

function DeviceRow({ d }: { d: Device }) {
  const t = useTheme();
  const open = () => router.push({ pathname: '/device/[id]', params: { id: d.id } });
  const body = (
    <>
      <KindMark kind={d.kind} />
      <View style={{ flex: 1, gap: 2 }}>
        <Row style={{ gap: 6, flexWrap: 'nowrap' }}>
          <T bold numberOfLines={1} style={{ flexShrink: 1 }}>{deviceName(d)}</T>
          {!d.known && <Badge label="NEW" color="#fbbf24" />}
          {d.info?.this_device && <Badge label="agent" />}
        </Row>
        <T muted size={13} numberOfLines={1}>
          {[d.ip ?? '–', shortVendor(d.vendor) ?? 'Unknown vendor', connectionShort(d.connection)].filter(Boolean).join(' · ')}
        </T>
      </View>
      <View style={{ alignItems: 'flex-end', gap: 4 }}>
        {!t.lcars && <Dot on={d.online} />}
        <T muted size={12}>{d.online ? (d.latency_ms != null ? `${d.latency_ms.toFixed(0)} ms` : 'online') : ago(d.last_seen)}</T>
      </View>
    </>
  );
  // LCARS: a bare readout line led by the kind block; offline devices are dimmed.
  if (t.lcars) {
    return (
      <Pressable onPress={open} style={({ pressed }) => ({ flexDirection: 'row', alignItems: 'center', gap: 12, opacity: pressed ? 0.55 : d.online ? 1 : 0.45 })}>
        {body}
      </Pressable>
    );
  }
  return (
    <Card onPress={open}>
      <Row style={{ flexWrap: 'nowrap' }}>{body}</Row>
    </Card>
  );
}
