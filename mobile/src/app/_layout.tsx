import { Antonio_400Regular, Antonio_700Bold, useFonts } from '@expo-google-fonts/antonio';
import { useLastNotificationResponse } from 'expo-notifications';
import { router, Stack } from 'expo-router';
import { useEffect } from 'react';
import { StatusBar } from 'expo-status-bar';
import { AgentProvider } from '../lib/agent';
import { LcarsHeader } from '../lib/lcars';
import { SkinProvider, useSkin, useTheme } from '../lib/ui';

export default function RootLayout() {
  return (
    <SkinProvider>
      <AgentProvider>
        <Shell />
      </AgentProvider>
    </SkinProvider>
  );
}

function Shell() {
  const t = useTheme();
  const { loaded } = useSkin();
  const [fontsLoaded, fontError] = useFonts({ Antonio_400Regular, Antonio_700Bold });
  const ready = loaded && (fontsLoaded || !!fontError);
  // Tapping an alert about a device opens that device (also when the tap launched the app).
  const tapped = useLastNotificationResponse();
  const tappedDevice = tapped?.notification.request.content.data?.device_id;
  useEffect(() => {
    if (ready && typeof tappedDevice === 'string') router.push({ pathname: '/device/[id]', params: { id: tappedDevice } });
  }, [ready, tappedDevice]);
  // Wait for the saved skin and the LCARS font so the first frame isn't the wrong look.
  if (!ready) return null;
  return (
    <>
      <StatusBar style={t.lcars ? 'light' : 'auto'} />
      <Stack
        screenOptions={{
          headerStyle: { backgroundColor: t.panel },
          headerTintColor: t.text,
          contentStyle: { backgroundColor: t.bg },
          header: t.lcars
            ? ({ options, back, navigation }) => (
                <LcarsHeader title={typeof options.title === 'string' ? options.title : ''} onBack={back ? navigation.goBack : undefined} />
              )
            : undefined,
        }}
      >
        <Stack.Screen name="(tabs)" options={{ headerShown: false }} />
        <Stack.Screen name="device/[id]" options={{ title: 'Device' }} />
        <Stack.Screen name="pair" options={{ title: 'Connect to agent' }} />
      </Stack>
    </>
  );
}
