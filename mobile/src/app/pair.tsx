import { CameraView, useCameraPermissions } from 'expo-camera';
import * as Network from 'expo-network';
import { router, useLocalSearchParams } from 'expo-router';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Alert, Platform, View } from 'react-native';
import { useAgent } from '../lib/agent';
import { Connection, discoverAgents, pairing, parsePairingLink } from '../lib/api';
import { Button, Card, Input, Screen, T } from '../lib/ui';

export default function Pair() {
  // Opened via deep link netthing://pair?url=...&token=...[&remote=...] (e.g. scanning the QR with the phone camera).
  const params = useLocalSearchParams<{ url?: string; token?: string; remote?: string }>();
  const { ready, conn, connect } = useAgent();
  const link = useMemo(() => pairing({ url: params.url, token: params.token, remote: params.remote }), [params.url, params.token, params.remote]);
  const [url, setUrl] = useState('');
  const [token, setToken] = useState('');
  // What the form was last filled in from: its public address goes along while the url is unchanged.
  const [source, setSource] = useState<Connection | null>(null);
  const [appliedLink, setAppliedLink] = useState<Connection | null>(null);
  const [busy, setBusy] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [found, setFound] = useState<string[] | null>(null);
  const [searching, setSearching] = useState(false);
  const [permission, requestPermission] = useCameraPermissions();
  const handled = useRef(false);
  const asked = useRef<Connection | null>(null);

  const fill = (c: Connection) => {
    setUrl(c.url);
    setToken(c.token);
    setSource(c);
  };
  if (link && link !== appliedLink) {
    setAppliedLink(link);
    fill(link);
  }

  const doConnect = async (c: Connection) => {
    setBusy(true);
    try {
      await connect(c);
      router.replace('/');
    } catch (e) {
      Alert.alert('Could not connect', (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  // Any web page can open a pairing link, so ask first. On web the filled-in form does that job.
  useEffect(() => {
    if (Platform.OS === 'web' || !ready || !link || asked.current === link) return;
    asked.current = link;
    Alert.alert(
      'Connect to this agent?',
      `A link wants to connect this app to ${link.url}` +
        (link.remote ? `\nPublic address: ${link.remote}` : '') +
        (conn ? `\n\nThis replaces the current agent, ${conn.url}.` : '') +
        '\n\nOnly continue if you opened the link yourself.',
      [
        { text: 'Cancel', style: 'cancel', onPress: () => conn && router.replace('/') },
        {
          text: conn ? 'Replace' : 'Connect',
          onPress: () =>
            connect(link)
              .then(() => router.replace('/'))
              .catch((e) => Alert.alert('Could not connect', (e as Error).message)),
        },
      ],
    );
  }, [ready, conn, connect, link]);

  const startScan = async () => {
    if (!permission?.granted) {
      const res = await requestPermission();
      if (!res.granted) return Alert.alert('Camera', 'Camera permission is needed to scan the pairing code.');
    }
    handled.current = false;
    setScanning(true);
  };

  const search = async () => {
    setSearching(true);
    try {
      const ip = await Network.getIpAddressAsync();
      const agents = await discoverAgents(ip);
      setFound(agents);
      if (agents.length === 1) setUrl(agents[0]);
    } catch (e) {
      Alert.alert('Search', (e as Error).message);
    } finally {
      setSearching(false);
    }
  };

  if (scanning) {
    return (
      <View style={{ flex: 1 }}>
        <CameraView
          style={{ flex: 1 }}
          barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
          onBarcodeScanned={({ data }) => {
            if (handled.current) return;
            const c = parsePairingLink(data);
            if (c) {
              handled.current = true;
              setScanning(false);
              fill(c);
              doConnect(c);
            }
          }}
        />
        <View style={{ padding: 16 }}>
          <Button title="Cancel" secondary onPress={() => setScanning(false)} />
        </View>
      </View>
    );
  }

  return (
    <Screen>
      <Card>
        <T bold size={18}>Pair with your netthing agent</T>
        <T muted>
          Run <T mono>netthing serve</T> on a Raspberry Pi, Mac, Windows or Linux machine on your network. It prints a QR code and an API token.
        </T>
        {Platform.OS !== 'web' && <Button title="Scan QR code" onPress={startScan} />}
      </Card>
      <Card>
        <T bold>Or enter details manually</T>
        <Input placeholder="Agent address, e.g. 192.168.1.20:7878" value={url} onChangeText={setUrl} keyboardType="url" />
        <Button title={searching ? 'Searching your network…' : 'Find agents on this network'} secondary busy={searching} onPress={search} />
        {found && found.length === 0 && <T muted size={13}>No agents found on port 7878.</T>}
        {found?.map((f) => (
          <Button key={f} title={f} secondary onPress={() => setUrl(f)} />
        ))}
        <Input placeholder="API token" value={token} onChangeText={setToken} secureTextEntry />
        <Button title="Connect" busy={busy} disabled={!url || !token} onPress={() => doConnect({ url, token, remote: url === source?.url ? source.remote : null })} />
      </Card>
    </Screen>
  );
}
