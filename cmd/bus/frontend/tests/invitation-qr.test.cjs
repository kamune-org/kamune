// Run with node --test tests/invitation-qr.test.cjs in cmd/bus/frontend.
// Exercise the same encoder and decoder as Bus, without a camera or
// connection. Keep the complete synthetic link out of test diagnostics.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { toCanvas } = require('qrcode');
const jsQR = require('jsqr');

const { cases: links } = require('../../../../docs/rfc/testdata/v3/invitations.json');
const { cases: components } = require('../../../../docs/rfc/testdata/v3/components.json');

async function render(text, scale, errorCorrectionLevel) {
  let pixels;
  const context = {
    createImageData(width, height) {
      return { data: new Uint8ClampedArray(4 * width * height) };
    },
    clearRect() {},
    putImageData({ data }) {
      pixels = data;
    },
  };
  const target = { getContext: () => context };
  // Use whole pixels per module. Forcing the 834-byte case into
  // the legacy 220-pixel card can make the result undecodable.
  await toCanvas(target, text, { margin: 4, scale, errorCorrectionLevel });
  return jsQR(pixels, target.width, target.height);
}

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
