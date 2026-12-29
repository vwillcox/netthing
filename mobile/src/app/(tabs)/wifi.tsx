import { router, useFocusEffect } from 'expo-router';
import { useCallback, useState } from 'react';
import { Pressable, View } from 'react-native';
import { useApi } from '../../lib/agent';
import { BluetoothDevice, BluetoothScan, WifiNetwork, WifiScan } from '../../lib/api';
import { shortVendor, signalBars, wifiGeneration } from '../../lib/format';
import { ago, Badge, Card, Chip, KindMark, Row, Screen, SectionBar, T, useTheme } from '../../lib/ui';

const BANDS = ['2.4 GHz', '5 GHz', '6 GHz'];

type Mode = 'wifi' | 'bluetooth';

/** What the agent's own radios hear: Wi-Fi networks and Bluetooth devices. */
export default function Nearby() {
  const { api } = useApi();
  const [mode, setMode] = useState<Mode>('wifi');
  const [wifi, setWifi] = useState<WifiScan | null>(null);
  const [bluetooth, setBluetooth] = useState<BluetoothScan | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const load = useCallback(
    () =>
      Promise.all([
        api.wifi().then(setWifi).catch(() => {}),
        // Agents from before Bluetooth scanning don't have the endpoint.
        api.bluetooth().then(setBluetooth, (e) => setBluetooth({ available: false, reason: (e as Error).message })),
      ]),
    [api],
  );
  useFocusEffect(
    useCallback(() => {
      load();
    }, [load]),
  );

  return (
    <Screen
      refreshing={refreshing}
      onRefresh={async () => {
        setRefreshing(true);
        await load();
        setRefreshing(false);
      }}
    >
      <Row>
        <Chip label="Wi-Fi" active={mode === 'wifi'} onPress={() => setMode('wifi')} />
        <Chip label="Bluetooth" active={mode === 'bluetooth'} onPress={() => setMode('bluetooth')} />
      </Row>
      {mode === 'wifi' ? <WifiNetworks scan={wifi} /> : <BluetoothDevices scan={bluetooth} />}
    </Screen>
  );
}

function Unavailable({ title, reason }: { title: string; reason: string }) {
  return (
    <Card>
      <T bold size={17}>{title}</T>
      <T muted size={13}>{reason}</T>
    </Card>
  );
}

function WifiNetworks({ scan }: { scan: WifiScan | null }) {
  if (!scan) return <T muted>Loading…</T>;
  if (!scan.available) return <Unavailable title="Wi-Fi networks" reason={scan.reason} />;
  const { networks } = scan.scan;
  return (
    <>
      <T muted size={13}>
        {`Heard by the agent's own radio (${scan.scan.interface}) over the last 15 minutes, updated ${ago(scan.scan.scanned_at)}. ` +
          "Bands its radio doesn't support (often 6 GHz) won't appear."}
      </T>
      {BANDS.map((band) => {
        const here = networks.filter((n) => n.band === band);
        if (here.length === 0) return null;
        return (
          <Card key={band}>
            <T bold size={17}>{band}</T>
            <Channels networks={here} />
            {here.map((n, i) => (
              <NetworkRow key={n.bssid ?? i} n={n} />
            ))}
          </Card>
        );
      })}
    </>
  );
}

/** How many networks share each channel: the busier, the more they slow each other down. */
function Channels({ networks }: { networks: WifiNetwork[] }) {
  const counts = new Map<number, number>();
  for (const n of networks) if (n.channel != null) counts.set(n.channel, (counts.get(n.channel) ?? 0) + 1);
  const list = [...counts.entries()].sort((a, b) => a[0] - b[0]);
  return (
    <T muted size={12}>
      Channels in use: {list.map(([ch, c]) => `${ch}${c > 1 ? ` (${c})` : ''}`).join(', ')}
    </T>
  );
}

/** ▂▄▆█, lit up to the signal's strength. */
function SignalBars({ dbm }: { dbm: number | null }) {
  const t = useTheme();
  const bars = signalBars(dbm);
  return (
    <T size={14} style={{ letterSpacing: 1 }}>
      {'▂▄▆█'.split('').map((b, i) => (
        <T key={i} size={14} style={{ color: i < bars ? t.text : t.line }}>{b}</T>
      ))}
    </T>
  );
}

function NetworkRow({ n }: { n: WifiNetwork }) {
  const t = useTheme();
  const details = [
    n.channel != null ? `ch ${n.channel}` : null,
    n.width_mhz ? `${n.width_mhz} MHz` : null,
    n.security,
    n.stations != null ? `${n.stations} client${n.stations === 1 ? '' : 's'}` : null,
    n.utilisation_pct != null ? `${n.utilisation_pct}% busy` : null,
  ].filter(Boolean);
  return (
    <View style={{ gap: 2, paddingVertical: 4, borderTopWidth: 1, borderTopColor: t.line }}>
      <Row style={{ flexWrap: 'nowrap' }}>
        <T bold numberOfLines={1} style={{ flexShrink: 1, opacity: n.ssid ? 1 : 0.6 }}>{n.ssid ?? (n.name_withheld ? 'Name withheld by macOS' : 'Hidden network')}</T>
        {n.yours && <Badge label="yours" />}
        <View style={{ flex: 1 }} />
        <T size={13}>{wifiGeneration(n.standard, n.band)}</T>
        <SignalBars dbm={n.signal_dbm} />
      </Row>
      <T muted size={12}>
        {details.join(' · ')}
        {n.signal_dbm != null ? ` · ${n.signal_dbm} dBm` : ''}
      </T>
    </View>
  );
}

function BluetoothDevices({ scan }: { scan: BluetoothScan | null }) {
  const t = useTheme();
  if (!scan) return <T muted>Loading…</T>;
  if (!scan.available) return <Unavailable title="Bluetooth devices" reason={scan.reason} />;
  const { devices } = scan.scan;
  return (
    <>
      <T muted size={13}>
        {`Heard by the agent's own radio (${scan.scan.adapter}) during the last scan, ${ago(scan.scan.scanned_at)}. ` +
          'A device with a private address changes it every so often, so it may be listed twice.'}
      </T>
      <SectionBar label={`${devices.length} device${devices.length === 1 ? '' : 's'}`} />
      <View style={{ gap: t.lcars ? 10 : 12 }}>
        {devices.map((d) => (
          <BluetoothRow key={d.address} d={d} />
        ))}
      </View>
    </>
  );
}

function BluetoothRow({ d }: { d: BluetoothDevice }) {
  const t = useTheme();
  const kind = d.kind?.replace('_', ' ');
  const details = [shortVendor(d.maker), ...d.services, d.random_address ? 'private address' : d.address].filter(Boolean);
  const body = (
    <>
      <KindMark kind={d.kind ?? 'bluetooth'} />
      <View style={{ flex: 1, gap: 2 }}>
        <Row style={{ gap: 6, flexWrap: 'nowrap' }}>
          <T bold numberOfLines={1} style={{ flexShrink: 1, opacity: d.name ? 1 : 0.6 }}>{d.name ?? `Unnamed ${kind ?? 'device'}`}</T>
          {d.connected ? <Badge label="connected" /> : d.paired ? <Badge label="paired" /> : null}
        </Row>
        <T muted size={13} numberOfLines={2}>{details.join(' · ')}</T>
        {d.same_as && (
          <Pressable onPress={() => router.push({ pathname: '/device/[id]', params: { id: d.same_as!.id } })}>
            <T size={13} style={{ color: t.accent }}>{`Probably ${d.same_as.name} on the network ›`}</T>
          </Pressable>
        )}
      </View>
      <View style={{ alignItems: 'flex-end', gap: 4 }}>
        <SignalBars dbm={d.signal_dbm} />
        <T muted size={12}>{d.signal_dbm != null ? `${d.signal_dbm} dBm` : '–'}</T>
      </View>
    </>
  );
  // LCARS: a bare readout line led by the kind block, as in the device list.
  if (t.lcars) return <Row style={{ gap: 12, flexWrap: 'nowrap' }}>{body}</Row>;
  return (
    <Card>
      <Row style={{ flexWrap: 'nowrap' }}>{body}</Row>
    </Card>
  );
}
