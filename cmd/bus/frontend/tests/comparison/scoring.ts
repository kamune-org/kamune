export type Screen = { own: string; peer: string };
export type Pair = [Screen, Screen];
export type Result = { difference: string; accepted: boolean | null; ms: number };

export function difference([a, b]: Pair) {
  for (const [label, left, right] of [
    ['A own', a.own, b.peer],
    ['B own', b.own, a.peer],
  ] as const) {
    if (left === right) continue;
    const words = right.split(/\s+/);
    const i = left.split(/\s+/).findIndex((word, j) => words[j] !== word);
    return label + ', sentence ' + (1 + Math.floor(i / 8)) + ', token ' + (1 + (i % 8));
  }
  return '';
}

export function summary(results: Result[], total: number) {
  const done = results.filter((r) => r.accepted !== null);
  const same = done.filter((r) => !r.difference);
  const different = done.filter((r) => r.difference);
  return {
    completed: done.length,
    abandoned: results.length - done.length,
    unseen: total - results.length,
    differences: different.length,
    missed: different.filter((r) => r.accepted).length,
    matches: same.length,
    falseRejections: same.filter((r) => !r.accepted).length,
    meanMs: done.length ? Math.round(done.reduce((n, r) => n + r.ms, 0) / done.length) : null,
    atOrOverTwoMinutes: done.filter((r) => r.ms >= 120000).length,
  };
}
