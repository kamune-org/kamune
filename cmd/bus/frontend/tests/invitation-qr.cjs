const { toCanvas } = require('qrcode');
const jsQR = require('jsqr');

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

module.exports = render;

// The Wails dispatch test passes a live synthetic invitation on stdin.
// Keep it out of command arguments, files and error messages.
if (require.main === module) {
  const text = require('node:fs').readFileSync(0, 'utf8');
  render(text, 4, 'M')
    .then((scan) => {
      if (!scan || scan.data !== text) throw new Error();
      process.stdout.write(Buffer.from(scan.binaryData));
    })
    .catch(() => {
      process.exitCode = 1;
    });
}
