import { useCallback, useEffect, useState } from 'react';
import { Alert, View } from 'react-native';
import { useApi } from '../../lib/agent';
import { Finding, Settings } from '../../lib/api';
import { Button, Card, Input, KV, Row, Screen, T, Toggle, useSkin, useTheme } from '../../lib/ui';

type Field = { key: string; label: string; type: 'number' | 'bool' | 'text' | 'time' | 'list' };

const SECTIONS: { title: string; fields: Field[] }[] = [
  {
    title: 'Alerts',
    fields: [
      { key: 'alert_new_device', label: 'New devices', type: 'bool' },
      { key: 'alert_internet', label: 'Internet outages', type: 'bool' },
      { key: 'alert_ip_change', label: 'A device changes IP address', type: 'bool' },
      { key: 'alert_all_devices', label: 'Any known device goes offline / online (not just watched)', type: 'bool' },
    ],
  },
  {
    title: 'Schedule',
    fields: [
      { key: 'scan_interval_secs', label: 'Scan every (seconds)', type: 'number' },
      { key: 'scan_times', label: 'Also scan at (HH:MM, comma separated)', type: 'list' },
      { key: 'quiet_start', label: 'Quiet hours start (HH:MM, blank = none)', type: 'time' },
      { key: 'quiet_end', label: 'Quiet hours end (HH:MM)', type: 'time' },
      { key: 'quiet_scan_interval_secs', label: 'Scan every during quiet hours (seconds, 0 = pause)', type: 'number' },
      { key: 'quiet_mute_alerts', label: 'Silence alerts during quiet hours (still listed under Events)', type: 'bool' },
      { key: 'internet_check_secs', label: 'Internet check every (seconds)', type: 'number' },
      { key: 'port_scan_interval_secs', label: "Re-check known devices' ports every (seconds)", type: 'number' },
      { key: 'offline_after_missed_scans', label: 'Offline after missed scans', type: 'number' },
    ],
  },
  {
    title: 'Other delivery',
    fields: [
      { key: 'ntfy_url', label: 'ntfy topic URL', type: 'text' },
      { key: 'webhook_url', label: 'Webhook URL', type: 'text' },
    ],
  },
  {
    title: 'Discovery',
    fields: [
      { key: 'snmp_community', label: 'SNMP community for reading devices\' own link details (blank = off)', type: 'text' },
      { key: 'discover_networks', label: "Find the router's other networks (VLANs) and scan them too", type: 'bool' },
      { key: 'bluetooth_scan', label: "List the Bluetooth devices the agent's own radio hears (Linux agents)", type: 'bool' },
      { key: 'extra_networks', label: 'Other networks to scan (e.g. 192.168.20.0/24, comma separated)', type: 'list' },
    ],
  },
  {
    title: 'Remote access',
    fields: [{ key: 'public_url', label: 'Public https:// address (reverse proxy), used when away from home', type: 'text' }],
  },
];

// While a field is being edited it holds the raw text; otherwise the agent's value.
const shown = (v: unknown, type: Field['type']) =>
  typeof v === 'string' ? v : type === 'list' ? ((v as string[] | null) ?? []).join(', ') : v == null ? '' : String(v);

const parsed = (v: string, type: Field['type']) =>
  type === 'number'
    ? Number(v.replace(/\D/g, '')) || 0
    : type === 'list'
      ? v.split(',').map((x) => x.trim()).filter(Boolean)
      : v.trim() || null;

export default function More() {
  const { api, status, conn, push, via, disconnect } = useApi();
  const t = useTheme();
  const { skin, setSkin } = useSkin();
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [saving, setSaving] = useState(false);

  const load = useCallback(
    () =>
      Promise.all([api.security(), api.settings()]).then(([f, s]) => {
        setFindings(f);
        setSettings(s);
      }),
    [api],
  );

  useEffect(() => {
    load().catch(() => {});
  }, [load]);

  const sevColor = (s: Finding['severity']) => (s === 'high' ? t.bad : s === 'medium' ? t.warn : t.muted);

  const save = async () => {
    if (!settings) return;
    setSaving(true);
    try {
      // Fields still being typed hold raw text; convert everything before sending.
      const body: Settings = { ...settings };
      for (const f of SECTIONS.flatMap((s) => s.fields)) {
        if (typeof body[f.key] === 'string') body[f.key] = parsed(body[f.key] as string, f.type);
      }
      setSettings(await api.saveSettings(body));
      Alert.alert('Settings', 'Saved');
    } catch (e) {
      Alert.alert('Settings', (e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const ackAll = async () => {
    try {
      const r = await api.ackAll();
      Alert.alert('Devices', `${r.acknowledged} device(s) marked as known`);
      await load();
    } catch (e) {
      Alert.alert('Devices', (e as Error).message);
    }
  };

  return (
    <Screen>
      <Card>
        <T bold size={17}>Appearance</T>
        <Row style={{ justifyContent: 'space-between' }}>
          <View style={{ flex: 1 }}>
            <T>LCARS interface</T>
            <T muted size={12}>Starship-console look: black field, colour blocks, condensed type</T>
          </View>
          <Toggle value={skin === 'lcars'} onValueChange={(v) => setSkin(v ? 'lcars' : 'standard')} />
        </Row>
      </Card>

      <Card>
        <T bold size={17}>Security check</T>
        {findings === null && <T muted>Loading…</T>}
        {findings?.length === 0 && <T>✅ No issues found. Run full port scans on devices for a deeper check.</T>}
        {findings?.map((f, i) => (
          <View key={i} style={{ gap: 2 }}>
            <T bold style={{ color: sevColor(f.severity) }}>{f.severity.toUpperCase()} · <T bold>{f.title}</T></T>
            {!!f.detail && <T muted size={13}>{f.detail}</T>}
          </View>
        ))}
        <Button title="Mark all devices as known" secondary onPress={ackAll} />
      </Card>

      <Card>
        <T bold size={17}>Agent settings</T>
        <T muted size={13}>
          {push
            ? 'Push alerts are on: this phone is notified even when the app is closed.'
            : 'Push alerts are off in this build, so alerts only show while the app is open. The ntfy app is an alternative for background alerts.'}
          {status?.schedule?.quiet_now ? ' Quiet hours are in effect now.' : ''}
        </T>
        {settings &&
          SECTIONS.map((s) => (
            <View key={s.title} style={{ gap: 10 }}>
              <T bold>{s.title}</T>
              {s.fields.map((f) =>
                f.type === 'bool' ? (
                  <Row key={f.key} style={{ justifyContent: 'space-between' }}>
                    <T style={{ flex: 1 }}>{f.label}</T>
                    <Toggle value={!!settings[f.key]} onValueChange={(v) => setSettings({ ...settings, [f.key]: v })} />
                  </Row>
                ) : (
                  <View key={f.key} style={{ gap: 4 }}>
                    <T muted size={13}>{f.label}</T>
                    <Input
                      value={shown(settings[f.key], f.type)}
                      keyboardType={f.type === 'number' ? 'number-pad' : f.type === 'text' ? 'url' : 'numbers-and-punctuation'}
                      onChangeText={(v) => setSettings({ ...settings, [f.key]: v })}
                      onEndEditing={(e) => setSettings((cur) => cur && { ...cur, [f.key]: parsed(e.nativeEvent.text, f.type) })}
                    />
                  </View>
                ),
              )}
            </View>
          ))}
        <Button title="Save settings" busy={saving} onPress={save} />
      </Card>

      <Card>
        <T bold size={17}>Agent</T>
        <KV
          rows={[
            ['Address', conn?.url ?? '–'],
            ['Public address', conn?.remote ?? 'not set (agent setting public_url)'],
            ['Connected via', via === 'remote' ? 'internet (public address)' : via === 'home' ? 'home network' : '–'],
            ['Host', status?.agent.name ?? '–'],
            ['Version', status?.agent.version ?? '–'],
            ['Platform', status ? `${status.agent.os}/${status.agent.arch}` : '–'],
            ['Interface', status?.network ? `${status.network.interface} (${status.network.local_ip})` : '–'],
            ['Discovery', status?.scan.method || '–'],
            ['Vendor DB', status ? `${status.agent.oui_entries} prefixes` : '–'],
          ]}
        />
        <Button
          title="Disconnect"
          danger
          onPress={() =>
            Alert.alert('Disconnect', 'Forget this agent on this phone?', [
              { text: 'Cancel', style: 'cancel' },
              { text: 'Disconnect', style: 'destructive', onPress: disconnect },
            ])
          }
        />
      </Card>
    </Screen>
  );
}
