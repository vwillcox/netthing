import { Redirect, Tabs } from 'expo-router';
import { ActivityIndicator, Text, View } from 'react-native';
import { useAgent } from '../../lib/agent';
import { LcarsHeader, LcarsTabBar } from '../../lib/lcars';
import { useTheme } from '../../lib/ui';

function icon(emoji: string) {
  const TabIcon = () => <Text style={{ fontSize: 20 }}>{emoji}</Text>;
  return TabIcon;
}

export default function TabLayout() {
  const { ready, conn, status } = useAgent();
  const t = useTheme();
  if (!ready) {
    return (
      <View style={{ flex: 1, alignItems: 'center', justifyContent: 'center', backgroundColor: t.bg }}>
        <ActivityIndicator />
      </View>
    );
  }
  if (!conn) return <Redirect href="/pair" />;
  return (
    <Tabs
      tabBar={t.lcars ? (props) => <LcarsTabBar {...props} /> : undefined}
      screenOptions={{
        header: t.lcars ? ({ options }) => <LcarsHeader title={options.title ?? ''} /> : undefined,
        headerStyle: { backgroundColor: t.panel },
        headerTintColor: t.text,
        tabBarStyle: { backgroundColor: t.panel, borderTopColor: t.line },
        tabBarActiveTintColor: t.accent,
        tabBarInactiveTintColor: t.muted,
      }}
    >
      <Tabs.Screen
        name="index"
        options={{
          title: 'Devices',
          tabBarIcon: icon('📡'),
          tabBarBadge: status?.counts.unknown ? status.counts.unknown : undefined,
        }}
      />
      <Tabs.Screen name="events" options={{ title: 'Events', tabBarIcon: icon('🔔') }} />
      <Tabs.Screen name="internet" options={{ title: 'Internet', tabBarIcon: icon('🌐') }} />
      <Tabs.Screen name="wifi" options={{ title: 'Nearby', tabBarIcon: icon('📶') }} />
      <Tabs.Screen name="tools" options={{ title: 'Tools', tabBarIcon: icon('🧰') }} />
      <Tabs.Screen name="more" options={{ title: 'More', tabBarIcon: icon('⚙️') }} />
    </Tabs>
  );
}
