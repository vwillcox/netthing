// Small charts drawn with plain views: no chart library needed for these.

import { View } from 'react-native';
import { T, useTheme } from './ui';

/** Vertical bars scaled to the largest value; null values draw as gaps. */
export function Bars({ values, colors, height = 64 }: { values: (number | null)[]; colors?: (string | undefined)[]; height?: number }) {
  const t = useTheme();
  const max = Math.max(1, ...values.map((v) => v ?? 0));
  return (
    <View style={{ height, flexDirection: 'row', alignItems: 'flex-end', gap: 1 }}>
      {values.map((v, i) => (
        <View
          key={i}
          style={{
            flex: 1,
            height: v == null ? 2 : Math.max(2, (v / max) * height),
            backgroundColor: v == null ? t.line : (colors?.[i] ?? t.accent),
            borderTopLeftRadius: 2,
            borderTopRightRadius: 2,
          }}
        />
      ))}
    </View>
  );
}

export type Span = { from: string; to: string; state: string };

/** A horizontal bar of time spans coloured by state, with a legend for the states present. */
export function Timeline({ spans, colors, labels }: { spans: Span[]; colors: Record<string, string>; labels: Record<string, string> }) {
  const t = useTheme();
  const ms = (s: Span) => Math.max(0, new Date(s.to).getTime() - new Date(s.from).getTime());
  const present = [...new Set(spans.map((s) => s.state))];
  return (
    <View style={{ gap: 6 }}>
      <View style={{ height: 14, flexDirection: 'row', borderRadius: 4, overflow: 'hidden', backgroundColor: t.line }}>
        {spans.map((s, i) => (
          <View key={i} style={{ flex: ms(s), backgroundColor: colors[s.state] ?? t.line }} />
        ))}
      </View>
      <View style={{ flexDirection: 'row', flexWrap: 'wrap', gap: 12 }}>
        {present.map((s) => (
          <View key={s} style={{ flexDirection: 'row', alignItems: 'center', gap: 4 }}>
            <View style={{ width: 10, height: 10, borderRadius: 2, backgroundColor: colors[s] ?? t.line }} />
            <T muted size={12}>{labels[s] ?? s}</T>
          </View>
        ))}
      </View>
    </View>
  );
}
