import { useCallback, useEffect, useState } from 'react';
import { Alert, View } from 'react-native';
import { useApi } from '../../lib/agent';
import { InternetInfo, Quality, SpeedTest, Upnp } from '../../lib/api';
import { Bars } from '../../lib/charts';
import { bpsLabel, durationLabel } from '../../lib/format';
import { Button, Card, Chip, KV, Row, Screen, Stat, T, useTheme } from '../../lib/ui';

/** Extra latency under load: how badly the line queues when it's busy (bufferbloat). */
function bloat(s: SpeedTest) {
  if (s.loaded_latency_ms == null) return null;
  const extra = Math.max(0, s.loaded_latency_ms - s.latency_ms);
  const grade = extra < 30 ? 'good' : extra < 100 ? 'fair: calls may stutter while someone downloads' : 'poor: expect lag while the line is busy';
  return { extra, grade };
}

export default function Internet() {
  const { api, status } = useApi();
  const [info, setInfo] = useState<InternetInfo | null>(null);
  const [history, setHistory] = useState<SpeedTest[]>([]);
  const [result, setResult] = useState<SpeedTest | null>(null);
  const [testing, setTesting] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [quality, setQuality] = useState<Quality | null>(null);
  const [hours, setHours] = useState(24);
  const [upnp, setUpnp] = useState<Upnp | null>(null);
  const t = useTheme();

  const load = useCallback(
    (full: boolean) =>
      Promise.all([full ? api.internet() : Promise.resolve(null), api.speedtests(), api.internetHistory(hours), api.upnp()]).then(
        ([i, h, q, u]) => {
          if (i) setInfo(i);
          setHistory(h);
          setQuality(q);
          setUpnp(u);
        },
      ),
    [api, hours],
  );

  useEffect(() => {
    load(false).catch(() => {});
  }, [load]);

  const inet = info ?? status?.internet;

  const runTest = async () => {
    setTesting(true);
    try {
      setResult(await api.speedtest());
      await load(false);
    } catch (e) {
      Alert.alert('Speed test', (e as Error).message);
    } finally {
      setTesting(false);
    }
  };

  return (
    <Screen
      refreshing={refreshing}
      onRefresh={async () => {
        setRefreshing(true);
        await load(true).catch(() => {});
        setRefreshing(false);
      }}
    >
      <Card>
        <T bold size={17}>{inet?.online === false ? '🔴 Offline' : '🟢 Online'}</T>
        <KV
          rows={[
            ['Latency', inet?.latency_ms != null ? `${inet.latency_ms.toFixed(1)} ms` : '–'],
            ['Public IP', inet?.public_ip ?? '–'],
            ['ISP', inet?.isp ?? '–'],
            ['Location', [inet?.city, inet?.region, inet?.country].filter(Boolean).join(', ') || '–'],
            ['Gateway', status?.network?.gateway_ip ?? '–'],
            ['DNS', status?.network?.dns_servers.join(', ') || '–'],
          ]}
        />
      </Card>

      <Card>
        <Row style={{ justifyContent: 'space-between' }}>
          <T bold size={17}>Speed test</T>
          <Button title={testing ? 'Testing…' : 'Run'} busy={testing} onPress={runTest} />
        </Row>
        <T muted size={13}>Runs on the agent against Cloudflare. Takes about 20 seconds.</T>
        {result && (
          <Row>
            <Stat value={`${result.download_mbps.toFixed(1)}`} label="Download Mbps" />
            <Stat value={`${result.upload_mbps.toFixed(1)}`} label="Upload Mbps" />
            <Stat value={`${result.latency_ms.toFixed(0)} ms`} label="Latency" />
            <Stat value={`${result.jitter_ms.toFixed(1)} ms`} label="Jitter" />
          </Row>
        )}
        {result && bloat(result) && (
          <T size={13}>
            Under load: {result.loaded_latency_ms!.toFixed(0)} ms (+{bloat(result)!.extra.toFixed(0)} ms), {bloat(result)!.grade}.
          </T>
        )}
      </Card>

      {quality && (
        <Card>
          <Row style={{ justifyContent: 'space-between' }}>
            <T bold size={17}>Connection quality</T>
            <Row style={{ gap: 6 }}>
              <Chip label="24 h" active={hours === 24} onPress={() => setHours(24)} />
              <Chip label="7 days" active={hours === 168} onPress={() => setHours(168)} />
            </Row>
          </Row>
          {quality.checks === 0 ? (
            <T muted size={13}>No checks recorded yet. The agent checks the connection every minute.</T>
          ) : (
            <>
              <Bars
                values={quality.buckets.map((b) => (b.checks ? (b.avg_ms ?? 0) : null))}
                colors={quality.buckets.map((b) => (b.loss_pct >= 50 ? t.bad : b.loss_pct > 0 ? t.warn : undefined))}
              />
              <T muted size={12}>Average latency per {hours === 24 ? '15 minutes' : '105 minutes'}; amber and red mark failed checks.</T>
              <Row>
                <Stat value={quality.avg_ms != null ? `${quality.avg_ms.toFixed(0)} ms` : '–'} label="Average" />
                <Stat value={quality.p95_ms != null ? `${quality.p95_ms.toFixed(0)} ms` : '–'} label="95% under" />
                <Stat value={quality.jitter_ms != null ? `${quality.jitter_ms.toFixed(1)} ms` : '–'} label="Jitter" />
                <Stat value={`${quality.loss_pct.toFixed(quality.loss_pct && quality.loss_pct < 1 ? 1 : 0)}%`} label="Failed checks" />
              </Row>
            </>
          )}
        </Card>
      )}

      {upnp && (
        <Card>
          <T bold size={17}>Router (UPnP)</T>
          {!upnp.available ? (
            <T muted size={13}>{upnp.reason}</T>
          ) : (
            <>
              <KV
                rows={[
                  ['Connection', [upnp.gateway.access_type, upnp.gateway.status].filter(Boolean).join(', ') || '–'],
                  ['Line rate', upnp.gateway.max_down_bps ? `↓${bpsLabel(upnp.gateway.max_down_bps)} ↑${bpsLabel(upnp.gateway.max_up_bps)}` : '–'],
                  ['Up for', durationLabel(upnp.gateway.uptime_secs) ?? '–'],
                  ['External IP', upnp.gateway.external_ip ?? '–'],
                ]}
              />
              <T bold>Ports opened by devices ({upnp.gateway.mappings.length})</T>
              {upnp.gateway.mappings.length === 0 && <T muted size={13}>None. No device has asked the router to open a port.</T>}
              {upnp.gateway.mappings.map((m) => (
                <T key={`${m.protocol}${m.external_port}`} size={13} style={{ opacity: m.enabled ? 1 : 0.5 }}>
                  {m.external_port}/{m.protocol} → {m.internal_client}:{m.internal_port}
                  {m.description ? `  "${m.description}"` : ''}
                </T>
              ))}
            </>
          )}
        </Card>
      )}

      {history.length > 0 && (
        <Card>
          <T bold>History</T>
          {history.map((h) => (
            <View key={h.ts} style={{ flexDirection: 'row', justifyContent: 'space-between' }}>
              <T muted size={13}>{new Date(h.ts).toLocaleDateString()} {new Date(h.ts).toLocaleTimeString()}</T>
              <T size={13}>
                ↓{h.download_mbps.toFixed(0)} ↑{h.upload_mbps.toFixed(0)} · {h.latency_ms.toFixed(0)} ms
                {h.loaded_latency_ms != null ? ` (${h.loaded_latency_ms.toFixed(0)} loaded)` : ''}
              </T>
            </View>
          ))}
        </Card>
      )}
    </Screen>
  );
}
