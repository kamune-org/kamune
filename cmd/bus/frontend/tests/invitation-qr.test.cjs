// Run with node --test tests/invitation-qr.test.cjs in cmd/bus/frontend.
// Exercise the same encoder and decoder as Bus, without a camera or
// connection. Keep the complete synthetic link out of test diagnostics.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const render = require('./invitation-qr.cjs');

const { cases: links } = require('../../../../docs/rfc/testdata/v3/invitations.json');
const { cases: components } = require('../../../../docs/rfc/testdata/v3/components.json');

const cutoff = components.find((entry) => entry.id === 'relay.cutoff');
assert.ok(cutoff);
assert.equal(links.length, 6);
for (const { id, expected } of [cutoff, ...links]) {
  test(id, async () => {
    const text = expected.link;
    if (id === 'invite.maximum') assert.equal(text.length, 834);
    const copied = Buffer.from(text, 'ascii');
    for (const level of ['L', 'M', 'Q', 'H']) {
      for (const scale of [4, 8]) {
        const scanned = await render(text, scale, level);
        assert.ok(scanned, `unreadable at ${level} scale ${scale}`);
        assert.ok(scanned.data === text, 'QR text mismatch');
        assert.ok(copied.equals(Buffer.from(scanned.binaryData)), 'QR byte mismatch');
      }
    }
  });
}
