import { router } from 'expo-router';
import { useCallback, useEffect, useState } from 'react';
import { View } from 'react-native';
import { useApi } from '../../lib/agent';
import { AgentEvent } from '../../lib/api';
import { Card, Screen, T } from '../../lib/ui';

const ICONS: Record<string, string> = {
  new_device: '🆕', online: '🟢', offline: '⚫', ip_changed: '🔁', internet_down: '🔴', internet_up: '✅', speedtest: '⚡',
};

export default function Events() {
  const { api, lastEvent } = useApi();
  const [events, setEvents] = useState<AgentEvent[]>([]);
  const [refreshing, setRefreshing] = useState(false);

  const load = useCallback(async () => {
    setEvents(await api.events(200));
  }, [api]);

  // Reload whenever a live event arrives.
  useEffect(() => {
    let active = true;
    api.events(200).then((e) => active && setEvents(e)).catch(() => {});
    return () => {
      active = false;
    };
  }, [api, lastEvent]);

  return (
    <Screen
      refreshing={refreshing}
      onRefresh={async () => {
        setRefreshing(true);
        await load().catch(() => {});
        setRefreshing(false);
      }}
    >
      {events.length === 0 && <T muted>No events yet. New devices, outages and watched devices going on/offline appear here.</T>}
      {events.map((e) => (
        <Card
          key={e.id}
          onPress={e.device_id ? () => router.push({ pathname: '/device/[id]', params: { id: e.device_id! } }) : undefined}
        >
          <View style={{ flexDirection: 'row', gap: 10 }}>
            <T size={18}>{ICONS[e.kind] ?? '•'}</T>
            <View style={{ flex: 1 }}>
              <T>{e.message}</T>
              <T muted size={12}>{new Date(e.ts).toLocaleString()}</T>
            </View>
          </View>
        </Card>
      ))}
    </Screen>
  );
}
