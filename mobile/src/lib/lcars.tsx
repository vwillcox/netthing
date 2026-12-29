// LCARS-style navigation chrome: a header with a top-left elbow and a tab bar with a bottom-left elbow.
// Together with the rail drawn by <Screen> they form the continuous frame around every screen.

import type { BottomTabBarProps } from 'expo-router/tabs';
import { Pressable, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { LCARS, LCARS_IDLE, useRailWidth, useTheme } from './ui';

const BAR = 18; // thickness of the horizontal bars
const INNER = 20; // radius of the elbow's inner (concave) corner

export function LcarsHeader({ title, onBack }: { title: string; onBack?: () => void }) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const rail = useRailWidth();
  return (
    <View style={{ backgroundColor: '#000', paddingTop: insets.top, flexDirection: 'row', height: insets.top + 72 }}>
      <View style={{ width: rail, backgroundColor: LCARS.orange, borderTopLeftRadius: Math.max(rail, 36) }} />
      <View style={{ flex: 1 }}>
        <View style={{ height: BAR, flexDirection: 'row', gap: 4 }}>
          <View style={{ flex: 1, backgroundColor: LCARS.orange }} />
          <View style={{ width: 56, backgroundColor: LCARS.lilac }} />
          <View style={{ width: 28, backgroundColor: LCARS.peach, borderTopRightRadius: BAR / 2, borderBottomRightRadius: BAR / 2 }} />
        </View>
        <View style={{ position: 'absolute', top: BAR, left: 0, width: INNER, height: INNER, backgroundColor: LCARS.orange }}>
          <View style={{ flex: 1, backgroundColor: '#000', borderTopLeftRadius: INNER }} />
        </View>
        <View style={{ flex: 1, flexDirection: 'row', alignItems: 'center', paddingLeft: INNER + 6, paddingRight: 10, gap: 10 }}>
          {onBack && (
            <Pressable
              onPress={onBack}
              accessibilityRole="button"
              accessibilityLabel="Back"
              style={({ pressed }) => ({
                backgroundColor: LCARS.lilac,
                borderRadius: 99,
                paddingLeft: 18,
                paddingRight: 12,
                paddingVertical: 4,
                opacity: pressed ? 0.7 : 1,
              })}
            >
              <Text style={{ fontFamily: t.fontBold, fontSize: 15, color: '#000' }}>BACK</Text>
            </Pressable>
          )}
          <Text
            numberOfLines={1}
            style={{ flex: 1, textAlign: 'right', fontFamily: t.fontBold, fontSize: 30, color: LCARS.orange, textTransform: 'uppercase', letterSpacing: 1 }}
          >
            {title}
          </Text>
        </View>
      </View>
    </View>
  );
}

export function LcarsTabBar({ state, descriptors, emitter, navigateToTab, insets }: BottomTabBarProps) {
  const t = useTheme();
  const rail = useRailWidth();
  return (
    <View style={{ backgroundColor: '#000', paddingBottom: insets.bottom, flexDirection: 'row' }}>
      <View style={{ width: rail, backgroundColor: LCARS.orange, borderBottomLeftRadius: Math.max(rail, 36) }} />
      <View style={{ flex: 1 }}>
        <View style={{ width: INNER, height: INNER, backgroundColor: LCARS.orange }}>
          <View style={{ flex: 1, backgroundColor: '#000', borderBottomLeftRadius: INNER }} />
        </View>
        <View style={{ height: 46, flexDirection: 'row', gap: 4 }}>
          <View style={{ width: 10, backgroundColor: LCARS.orange }} />
          {state.routes.map((route, i) => {
            const { options } = descriptors[route.key];
            const focused = state.index === i;
            const label = typeof options.title === 'string' ? options.title : route.name;
            const badge = options.tabBarBadge;
            const onPress = () => {
              const event = emitter.emit({ type: 'tabPress', target: route.key, canPreventDefault: true });
              if (!focused && !event.defaultPrevented) navigateToTab(route.key);
            };
            return (
              <Pressable
                key={route.key}
                onPress={onPress}
                accessibilityRole="tab"
                accessibilityState={{ selected: focused }}
                accessibilityLabel={label}
                style={({ pressed }) => ({
                  flex: 1,
                  backgroundColor: focused ? LCARS.gold : LCARS_IDLE[i % LCARS_IDLE.length],
                  opacity: pressed ? 0.6 : 1,
                  justifyContent: 'space-between',
                  alignItems: 'flex-end',
                  paddingHorizontal: 4,
                  paddingVertical: 2,
                })}
              >
                <Text style={{ fontFamily: t.font, fontSize: 11, color: '#000' }}>
                  {badge != null ? `${badge} NEW` : String(i + 1).padStart(2, '0')}
                </Text>
                <Text numberOfLines={1} adjustsFontSizeToFit style={{ fontFamily: t.fontBold, fontSize: 15, color: '#000', textTransform: 'uppercase' }}>
                  {label}
                </Text>
              </Pressable>
            );
          })}
          <View style={{ width: 24, backgroundColor: LCARS.peach, borderTopRightRadius: 23, borderBottomRightRadius: 23 }} />
        </View>
      </View>
    </View>
  );
}
