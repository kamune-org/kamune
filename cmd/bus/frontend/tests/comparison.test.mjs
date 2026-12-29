import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { difference, summary } from './comparison/scoring.ts';

test('both reciprocal comparisons include each count and word exactly once', () => {
  const cases = JSON.parse(
    execFileSync(
      'go',
      ['run', '-tags', 'kamune_v3_integration', '../../../internal/clienttest/comparison'],
      { encoding: 'utf8' }
    )
  );
  for (let start = 0; start < cases.length; start += 8) {
    const changes = cases.slice(start, start + 8).map(difference).filter(Boolean);
    assert.equal(changes.length, 4);
    assert.equal(new Set(changes.map((label) => label.split(', ')[1])).size, 4);
  }
  const positions = new Set();
  let controls = 0;
  for (const [a, b] of cases) {
    assert.notEqual(a.own, a.peer);
    assert.notEqual(b.own, b.peer);
    const label = difference([a, b]);
    const left = [a.own, b.own].join('\n').split(/\s+/);
    const right = [b.peer, a.peer].join('\n').split(/\s+/);
    assert.equal(left.length, 64);
    assert.equal(right.length, 64);
    const differences = left.map((w, i) => (w === right[i] ? -1 : i)).filter((i) => i !== -1);
    if (!label) {
      assert.equal(differences.length, 0);
      controls++;
    } else {
      assert.equal(differences.length, 1);
      const i = differences[0];
      assert.equal(
        label,
        `${i < 32 ? 'A' : 'B'} own, sentence ${1 + Math.floor((i % 32) / 8)}, token ${1 + (i % 8)}`
      );
      positions.add(i);
    }
  }
  assert.equal(controls, 64);
  assert.equal(positions.size, 64);
  assert.equal(cases.length, 128);
});

test('unseen and abandoned comparisons never change decision denominators', () => {
  assert.deepEqual(
    summary(
      [
        { difference: '', accepted: false, ms: 1000 },
        { difference: '', accepted: true, ms: 2000 },
        { difference: 'A', accepted: true, ms: 120000 },
        { difference: 'B', accepted: false, ms: 1000 },
        { difference: 'B', accepted: null, ms: 130000 },
      ],
      8
    ),
    {
      completed: 4,
      abandoned: 1,
      unseen: 3,
      differences: 2,
      missed: 1,
      matches: 2,
      falseRejections: 1,
      meanMs: 31000,
      atOrOverTwoMinutes: 1,
    }
  );
  assert.equal(summary([], 8).meanMs, null);
});
