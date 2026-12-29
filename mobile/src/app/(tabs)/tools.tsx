import { useLocalSearchParams } from 'expo-router';
import { useState } from 'react';
import { useApi } from '../../lib/agent';
import { Button, Card, Chip, Input, Row, Screen, T } from '../../lib/ui';

const TOOLS = [
  { id: 'ping', label: 'Ping', placeholder: 'Host or IP' },
  { id: 'traceroute', label: 'Traceroute', placeholder: 'Host or IP' },
  { id: 'portscan', label: 'Port scan', placeholder: 'Host or IP' },
  { id: 'dns', label: 'DNS lookup', placeholder: 'Hostname or IP' },
  { id: 'wol', label: 'Wake on LAN', placeholder: 'MAC address' },
] as const;
type ToolId = (typeof TOOLS)[number]['id'];

export default function Tools() {
  const params = useLocalSearchParams<{ tool?: ToolId; host?: string }>();
  const { api } = useApi();
  const [tool, setTool] = useState<ToolId>('ping');
  const [host, setHost] = useState('');
  const [out, setOut] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async (which = tool, target = host) => {
    const h = target.trim();
    if (!h) return;
    setBusy(true);
    setOut('Running on agent…');
    try {
      if (which === 'ping') {
        const r = await api.ping(h, 5);
        setOut(
          r.samples.map((s, i) => `seq=${i} ${s == null ? 'timeout' : s.toFixed(1) + ' ms'}`).join('\n') +
            `\n\n${r.received}/${r.sent} received · min/avg/max ${[r.min_ms, r.avg_ms, r.max_ms].map((v) => (v == null ? '–' : v.toFixed(1))).join('/')} ms`,
        );
      } else if (which === 'traceroute') {
        const hops = await api.traceroute(h);
        setOut(hops.map((x) => `${String(x.ttl).padStart(2)}  ${x.host ?? '*'}${x.rtt_ms != null ? '  ' + x.rtt_ms.toFixed(1) + ' ms' : ''}`).join('\n'));
      } else if (which === 'portscan') {
        const r = await api.portscan(h);
        setOut(r.ports.map((p) => `${String(p.port).padStart(5)}  ${p.service}${p.banner ? '  ' + p.banner : ''}`).join('\n') || 'No open ports found');
      } else if (which === 'dns') {
        setOut(JSON.stringify(await api.dns(h), null, 2));
      } else {
        await api.wol(h);
        setOut(`Magic packet sent to ${h}`);
      }
    } catch (e) {
      setOut('Error: ' + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  // Deep-linked from a device ("Ping" button): prefill once per distinct link.
  // Links can come from outside the app too, so the tool may not exist.
  const linkKey = TOOLS.some((x) => x.id === params.tool) && params.host ? `${params.tool}|${params.host}` : null;
  const [appliedLink, setAppliedLink] = useState<string | null>(null);
  if (linkKey && linkKey !== appliedLink) {
    setAppliedLink(linkKey);
    setTool(params.tool!);
    setHost(params.host!);
    setOut(null);
  }

  const current = TOOLS.find((x) => x.id === tool)!;
  return (
    <Screen>
      <Row>
        {TOOLS.map((x) => (
          <Chip key={x.id} label={x.label} active={tool === x.id} onPress={() => setTool(x.id)} />
        ))}
      </Row>
      <Input placeholder={current.placeholder} value={host} onChangeText={setHost} onSubmitEditing={() => run()} returnKeyType="go" />
      <Button title={`Run ${current.label.toLowerCase()}`} busy={busy} onPress={() => run()} />
      <T muted size={12}>Tools run on the agent, so results reflect its network position.</T>
      {out && (
        <Card>
          <T mono>{out}</T>
        </Card>
      )}
    </Screen>
  );
}
