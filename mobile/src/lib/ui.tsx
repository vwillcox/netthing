// Small shared UI kit with light/dark theming and an optional LCARS skin.

import * as SecureStore from 'expo-secure-store';
import { createContext, ReactNode, useCallback, useContext, useEffect, useId, useMemo, useState } from 'react';
import {
  ActivityIndicator,
  Platform,
  Pressable,
  RefreshControl,
  ScrollView,
  StyleProp,
  StyleSheet,
  Text,
  TextInput,
  TextInputProps,
  TextStyle,
  Switch,
  useColorScheme,
  useWindowDimensions,
  View,
  ViewStyle,
} from 'react-native';

const light = {
  bg: '#f4f6fa', panel: '#ffffff', text: '#0f172a', muted: '#64748b', line: '#e2e8f0',
  accent: '#2563eb', ok: '#16a34a', bad: '#dc2626', warn: '#d97706', chip: '#eef2ff', onAccent: '#ffffff',
  lcars: false, font: undefined as string | undefined, fontBold: undefined as string | undefined,
};
export type Theme = typeof light;
const dark: Theme = {
  ...light,
  bg: '#0b1120', panel: '#111a2e', text: '#e2e8f0', muted: '#94a3b8', line: '#1e293b',
  accent: '#60a5fa', ok: '#4ade80', bad: '#f87171', warn: '#fbbf24', chip: '#1e293b', onAccent: '#0b1120',
};

/** LCARS-style palette: black field, pastel blocks, condensed caps. */
export const LCARS = {
  orange: '#ff9900', peach: '#ff9966', tan: '#ffcc99', gold: '#ffcc66', lilac: '#cc99cc',
  violet: '#9999ff', sky: '#99ccff', red: '#cc6666', green: '#99cc99',
};
export const LCARS_CYCLE = [LCARS.orange, LCARS.lilac, LCARS.violet, LCARS.peach, LCARS.sky, LCARS.gold];
/** Colours for unselected controls; gold is reserved for the selected one. */
export const LCARS_IDLE = [LCARS.violet, LCARS.lilac, LCARS.peach, LCARS.sky, LCARS.red];
const lcars: Theme = {
  bg: '#000000', panel: '#000000', text: LCARS.tan, muted: LCARS.violet, line: '#222222',
  accent: LCARS.orange, ok: LCARS.green, bad: '#ff5555', warn: LCARS.gold, chip: LCARS.lilac, onAccent: '#000000',
  lcars: true, font: 'Antonio_400Regular', fontBold: 'Antonio_700Bold',
};

export type Skin = 'standard' | 'lcars';
const SKIN_KEY = 'netthing.skin';
const SkinCtx = createContext<{ skin: Skin; loaded: boolean; setSkin: (s: Skin) => void }>({
  skin: 'standard',
  loaded: true,
  setSkin: () => {},
});

const prefs = {
  async get(k: string): Promise<string | null> {
    if (Platform.OS === 'web') return globalThis.localStorage?.getItem(k) ?? null;
    return SecureStore.getItemAsync(k);
  },
  async set(k: string, v: string) {
    if (Platform.OS === 'web') globalThis.localStorage?.setItem(k, v);
    else await SecureStore.setItemAsync(k, v);
  },
};

export function SkinProvider({ children }: { children: ReactNode }) {
  const [skin, setSkinState] = useState<Skin>('standard');
  const [loaded, setLoaded] = useState(false);
  useEffect(() => {
    prefs
      .get(SKIN_KEY)
      .then((v) => v === 'lcars' && setSkinState('lcars'))
      .catch(() => {})
      .finally(() => setLoaded(true));
  }, []);
  const setSkin = useCallback((s: Skin) => {
    setSkinState(s);
    prefs.set(SKIN_KEY, s).catch(() => {});
  }, []);
  const value = useMemo(() => ({ skin, loaded, setSkin }), [skin, loaded, setSkin]);
  return <SkinCtx.Provider value={value}>{children}</SkinCtx.Provider>;
}

export function useSkin() {
  return useContext(SkinCtx);
}

export function useTheme(): Theme {
  const scheme = useColorScheme();
  const { skin } = useSkin();
  if (skin === 'lcars') return lcars;
  return scheme === 'dark' ? dark : light;
}

/** A stable LCARS block colour for this component instance, so panels vary like the real thing. */
function useCycleColor(colors: string[] = LCARS_CYCLE): string {
  const id = useId();
  let h = 0;
  for (const c of id) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return colors[h % colors.length];
}

/** Width of the LCARS side rail: slim on phones, wider on unfolded/tablet screens. */
export function useRailWidth() {
  const { width } = useWindowDimensions();
  return width < 500 ? 36 : 88;
}

export const KIND_ICONS: Record<string, string> = {
  router: '🛜', access_point: '📶', switch: '🔀', computer: '🖥️', laptop: '💻', server: '🗄️', nas: '💾',
  phone: '📱', tablet: '📲', tv: '📺', media_player: '📺', speaker: '🔊', game_console: '🎮', printer: '🖨️',
  camera: '📷', smart_home: '🏠', smart_plug: '🔌', light: '💡', thermostat: '🌡️', iot: '📟', raspberry_pi: '🍓',
  virtual_machine: '🧊', watch: '⌚', unknown: '❔',
};

/** LCARS: short codes shown in a device's block in place of an icon. */
const KIND_CODES: Record<string, string> = {
  router: 'RTR', access_point: 'AP', switch: 'SW', computer: 'PC', laptop: 'LAP', server: 'SRV', nas: 'NAS',
  phone: 'PHN', tablet: 'TAB', tv: 'TV', media_player: 'MED', speaker: 'SPK', game_console: 'GME', printer: 'PRN',
  camera: 'CAM', smart_home: 'HOM', smart_plug: 'PLG', light: 'LGT', thermostat: 'THM', iot: 'IOT', raspberry_pi: 'RPI',
  virtual_machine: 'VM', watch: 'WCH', unknown: 'UNK',
};

/** Kinds only Bluetooth devices have ([icon, LCARS code]), kept out of the device type picker. */
const BLUETOOTH_KINDS: Record<string, [string, string]> = {
  headphones: ['🎧', 'HDP'], input: ['⌨️', 'INP'], tracker: ['🏷️', 'TAG'], health: ['❤️', 'HLT'], sensor: ['🌡️', 'SNS'],
  beacon: ['📍', 'BCN'], bluetooth: ['🔷', 'BT'],
};

/** LCARS: one colour per family of devices, so a block's colour means something. */
function kindColor(kind: string) {
  if (['router', 'access_point', 'switch'].includes(kind)) return LCARS.orange;
  if (['computer', 'laptop', 'server', 'nas', 'virtual_machine', 'raspberry_pi', 'input'].includes(kind)) return LCARS.violet;
  if (['phone', 'tablet', 'watch'].includes(kind)) return LCARS.sky;
  if (['tv', 'media_player', 'speaker', 'game_console', 'headphones'].includes(kind)) return LCARS.lilac;
  if (kind === 'printer') return LCARS.tan;
  if (kind === 'unknown') return LCARS.red;
  return LCARS.peach;
}

/** A device's kind: its emoji, or in the LCARS skin a coloured block with a short code. */
export function KindMark({ kind, size = 26 }: { kind: string; size?: number }) {
  const t = useTheme();
  if (!t.lcars) return <T size={size}>{KIND_ICONS[kind] ?? BLUETOOTH_KINDS[kind]?.[0] ?? '❔'}</T>;
  const h = Math.round(size * 1.7);
  return (
    <View style={[styles.lcarsKind, { width: Math.round(h * 1.4), height: h, borderTopLeftRadius: h / 2, borderBottomLeftRadius: h / 2, backgroundColor: kindColor(kind) }]}>
      <Text style={{ fontFamily: t.fontBold, fontSize: Math.round(size * 0.65), color: '#000' }}>{KIND_CODES[kind] ?? BLUETOOTH_KINDS[kind]?.[1] ?? 'UNK'}</Text>
    </View>
  );
}

/** Heads a list: a caption, or in the LCARS skin a divider bar with the label set into it. */
export function SectionBar({ label }: { label: string }) {
  const t = useTheme();
  if (!t.lcars) return <T muted size={13}>{label}</T>;
  return (
    <View style={{ flexDirection: 'row', alignItems: 'center', gap: 4 }}>
      <View style={[styles.lcarsBar, { width: 22, backgroundColor: LCARS.orange, borderTopLeftRadius: 7, borderBottomLeftRadius: 7 }]} />
      <View style={[styles.lcarsBar, { flex: 1, backgroundColor: LCARS.orange }]} />
      <Text style={{ fontFamily: t.fontBold, fontSize: 20, color: LCARS.orange, textTransform: 'uppercase', letterSpacing: 1, paddingHorizontal: 6 }}>{label}</Text>
      <View style={[styles.lcarsBar, { width: 36, backgroundColor: LCARS.lilac, borderTopRightRadius: 7, borderBottomRightRadius: 7 }]} />
    </View>
  );
}

export function deviceName(d:{ custom_name: string | null; model: string | null; hostname: string | null; vendor: string | null; ip: string | null; id: string }) {
  return d.custom_name || d.model || d.hostname || d.vendor || d.ip || d.id;
}

export function ago(ts: string | null | undefined) {
  if (!ts) return '–';
  const s = (Date.now() - new Date(ts).getTime()) / 1000;
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

export function Screen({ children, refreshing, onRefresh }: { children: ReactNode; refreshing?: boolean; onRefresh?: () => void }) {
  const t = useTheme();
  const scroll = (
    <ScrollView
      style={{ flex: 1, backgroundColor: t.bg }}
      contentContainerStyle={{ padding: t.lcars ? 12 : 16, gap: 12, paddingBottom: 40 }}
      keyboardShouldPersistTaps="handled"
      refreshControl={
        onRefresh ? <RefreshControl refreshing={!!refreshing} onRefresh={onRefresh} tintColor={t.accent} colors={[t.accent]} /> : undefined
      }
    >
      {children}
    </ScrollView>
  );
  if (!t.lcars) return scroll;
  return (
    <View style={{ flex: 1, flexDirection: 'row', backgroundColor: t.bg }}>
      <LcarsRail />
      {scroll}
    </View>
  );
}

/** The LCARS left-hand rail: stacked coloured blocks with small numeric codes, continuing the header elbow. */
const RAIL_BLOCKS = [
  { color: LCARS.orange, flex: 3, code: '01' },
  { color: LCARS.peach, flex: 1, code: '7878' },
  { color: LCARS.lilac, flex: 2, code: '03' },
  { color: LCARS.violet, flex: 4, code: '1701' },
  { color: LCARS.orange, flex: 1, code: '' },
];

export function LcarsRail() {
  const w = useRailWidth();
  return (
    <View style={{ width: w, gap: 4 }}>
      {RAIL_BLOCKS.map((b, i) => (
        <View key={i} style={{ flex: b.flex, backgroundColor: b.color, justifyContent: 'flex-end', alignItems: 'flex-end', padding: 4 }}>
          {w > 60 && !!b.code && <Text style={{ fontFamily: lcars.font, fontSize: 13, color: '#000' }}>{b.code}</Text>}
        </View>
      ))}
    </View>
  );
}

export function Card({ children, style, onPress }: { children: ReactNode; style?: StyleProp<ViewStyle>; onPress?: () => void }) {
  const t = useTheme();
  const color = useCycleColor();
  const base = t.lcars
    ? [styles.lcarsCard, { borderLeftColor: color }, style]
    : [styles.card, { backgroundColor: t.panel, borderColor: t.line }, style];
  if (onPress) {
    return (
      <Pressable onPress={onPress} style={({ pressed }) => [...base, pressed && { opacity: t.lcars ? 0.55 : 0.7 }]}>
        {children}
      </Pressable>
    );
  }
  return <View style={base}>{children}</View>;
}

export function T({ children, muted, bold, size, style, mono, numberOfLines }: {
  children: ReactNode; muted?: boolean; bold?: boolean; size?: number; style?: StyleProp<TextStyle>; mono?: boolean; numberOfLines?: number;
}) {
  const t = useTheme();
  // Antonio is condensed, so LCARS text runs a little larger; labels and headings go upper case.
  const fontSize = (size ?? 15) + (t.lcars ? 2 : 0);
  return (
    <Text
      numberOfLines={numberOfLines}
      style={[
        { color: muted ? t.muted : t.text, fontSize, fontWeight: bold ? '600' : '400' },
        t.lcars && { fontFamily: bold ? t.fontBold : t.font, fontWeight: 'normal', letterSpacing: 0.5 },
        t.lcars && (bold || muted) && { textTransform: 'uppercase' },
        mono && !t.lcars && { fontFamily: 'Courier', fontSize: size ?? 13 },
        style,
      ]}
    >
      {children}
    </Text>
  );
}

export function Button({ title, onPress, secondary, danger, busy, disabled, style }: {
  title: string; onPress: () => void; secondary?: boolean; danger?: boolean; busy?: boolean; disabled?: boolean; style?: StyleProp<ViewStyle>;
}) {
  const t = useTheme();
  const bg = t.lcars ? (danger ? LCARS.red : secondary ? LCARS.lilac : LCARS.orange) : secondary || danger ? t.chip : t.accent;
  const fg = t.lcars ? '#000' : danger ? t.bad : secondary ? t.text : t.onAccent;
  return (
    <Pressable
      onPress={onPress}
      disabled={disabled || busy}
      style={({ pressed }) => [
        t.lcars ? styles.lcarsBtn : styles.btn,
        { backgroundColor: bg, opacity: disabled ? 0.4 : pressed ? 0.7 : 1 },
        style,
      ]}
    >
      {busy ? (
        <ActivityIndicator color={fg} />
      ) : (
        <Text
          style={
            t.lcars
              ? { color: fg, fontFamily: t.fontBold, fontSize: 17, textTransform: 'uppercase', letterSpacing: 1 }
              : { color: fg, fontWeight: '600' }
          }
        >
          {title}
        </Text>
      )}
    </Pressable>
  );
}

/** A selectable pill (filters, tool pickers). */
export function Chip({ label, active, onPress }: { label: string; active: boolean; onPress: () => void }) {
  const t = useTheme();
  const color = useCycleColor(LCARS_IDLE);
  if (t.lcars) {
    return (
      <Pressable
        onPress={onPress}
        style={({ pressed }) => [styles.lcarsChip, { backgroundColor: active ? LCARS.gold : color, opacity: pressed ? 0.7 : 1 }]}
      >
        <Text style={{ color: '#000', fontFamily: t.fontBold, fontSize: 15, textTransform: 'uppercase' }}>{label}</Text>
      </Pressable>
    );
  }
  return (
    <Pressable
      onPress={onPress}
      style={{ paddingHorizontal: 12, paddingVertical: 6, borderRadius: 99, backgroundColor: active ? t.accent : t.chip }}
    >
      <Text style={{ fontSize: 13, color: active ? t.onAccent : t.text }}>{label}</Text>
    </Pressable>
  );
}

export function Toggle({ value, onValueChange }: { value: boolean; onValueChange: (v: boolean) => void }) {
  const t = useTheme();
  return (
    <Switch
      value={value}
      onValueChange={onValueChange}
      trackColor={t.lcars ? { false: '#333', true: LCARS.violet } : undefined}
      thumbColor={t.lcars ? (value ? LCARS.orange : LCARS.lilac) : undefined}
    />
  );
}

export function Input(props: TextInputProps) {
  const t = useTheme();
  return (
    <TextInput
      placeholderTextColor={t.muted}
      autoCapitalize="none"
      autoCorrect={false}
      {...props}
      style={[
        styles.input,
        { color: t.text, borderColor: t.line, backgroundColor: t.bg },
        t.lcars && styles.lcarsInput,
        t.lcars && { fontFamily: t.font, fontSize: 17 },
        props.style,
      ]}
    />
  );
}

export function Row({ children, style }: { children: ReactNode; style?: StyleProp<ViewStyle> }) {
  return <View style={[{ flexDirection: 'row', alignItems: 'center', gap: 8, flexWrap: 'wrap' }, style]}>{children}</View>;
}

export function Stat({ value, label }: { value: string | number; label: string }) {
  const t = useTheme();
  const color = useCycleColor();
  if (t.lcars) {
    return (
      <View style={[styles.stat, styles.lcarsStat, { backgroundColor: color }]}>
        <Text style={{ color: '#000', fontSize: 30, fontFamily: t.fontBold }}>{value}</Text>
        <Text style={{ color: '#000', fontSize: 13, fontFamily: t.font, textTransform: 'uppercase' }}>{label}</Text>
      </View>
    );
  }
  return (
    <View style={[styles.stat, { backgroundColor: t.panel, borderColor: t.line }]}>
      <Text style={{ color: t.text, fontSize: 20, fontWeight: '700' }}>{value}</Text>
      <Text style={{ color: t.muted, fontSize: 12 }}>{label}</Text>
    </View>
  );
}

export function Badge({ label, color }: { label: string; color?: string }) {
  const t = useTheme();
  if (t.lcars) {
    return (
      <View style={{ backgroundColor: color ? LCARS.gold : LCARS.sky, borderRadius: 99, paddingHorizontal: 9, paddingVertical: 1 }}>
        <Text style={{ color: '#000', fontSize: 12, fontFamily: t.fontBold, textTransform: 'uppercase' }}>{label}</Text>
      </View>
    );
  }
  return (
    <View style={{ backgroundColor: color ?? t.chip, borderRadius: 99, paddingHorizontal: 7, paddingVertical: 1 }}>
      <Text style={{ color: color ? '#000' : t.accent, fontSize: 11, fontWeight: '700' }}>{label}</Text>
    </View>
  );
}

export function Dot({ on }: { on: boolean }) {
  const t = useTheme();
  if (t.lcars) return <View style={{ width: 18, height: 9, borderRadius: 5, backgroundColor: on ? t.ok : '#333' }} />;
  return <View style={{ width: 9, height: 9, borderRadius: 5, backgroundColor: on ? t.ok : t.muted }} />;
}

export function KV({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <View style={{ gap: 6 }}>
      {rows.map(([k, v]) => (
        <View key={k} style={{ flexDirection: 'row', gap: 12 }}>
          <T muted style={{ width: 110 }}>{k}</T>
          <View style={{ flex: 1 }}>{typeof v === 'string' || typeof v === 'number' ? <T>{v}</T> : v}</View>
        </View>
      ))}
    </View>
  );
}

const styles = StyleSheet.create({
  card: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 12, padding: 14, gap: 8 },
  btn: { borderRadius: 10, paddingHorizontal: 14, paddingVertical: 10, alignItems: 'center', justifyContent: 'center', minHeight: 42 },
  input: { borderWidth: 1, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 10, fontSize: 15 },
  stat: { flexGrow: 1, flexBasis: '45%', borderWidth: StyleSheet.hairlineWidth, borderRadius: 12, padding: 12 },
  // LCARS: panels hang off a thick coloured left edge with a rounded cap; buttons are pills with
  // their label pushed to the right; stats are solid blocks.
  lcarsCard: { backgroundColor: '#000', borderLeftWidth: 14, borderTopLeftRadius: 22, borderBottomLeftRadius: 22, paddingVertical: 10, paddingLeft: 14, paddingRight: 4, gap: 8 },
  lcarsBtn: { borderRadius: 99, paddingHorizontal: 20, paddingVertical: 8, alignItems: 'flex-end', justifyContent: 'flex-end', minHeight: 44 },
  lcarsChip: { borderRadius: 99, paddingLeft: 22, paddingRight: 12, paddingVertical: 4, alignItems: 'flex-end' },
  lcarsInput: { borderWidth: 0, borderLeftWidth: 10, borderBottomWidth: 2, borderColor: LCARS.violet, borderRadius: 0, borderTopLeftRadius: 14, borderBottomLeftRadius: 14 },
  lcarsStat: { borderWidth: 0, borderRadius: 0, borderTopLeftRadius: 26, borderBottomLeftRadius: 26, alignItems: 'flex-end' },
  // Device kind blocks are LCARS buttons: rounded on the left, label in the bottom-right corner.
  lcarsKind: { justifyContent: 'flex-end', alignItems: 'flex-end', paddingHorizontal: 6, paddingVertical: 3 },
  lcarsBar: { height: 14 },
});
