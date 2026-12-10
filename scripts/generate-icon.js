'use strict';

const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');

const MEDIA_DIR = path.resolve(__dirname, '..', 'media');

function buildCrcTable() {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
}

const CRC_TABLE = buildCrcTable();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(tag, data) {
  const tagBuf = Buffer.from(tag, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([tagBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, tagBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0;
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function renderIconPng(size = 128) {
  const rgba = Buffer.alloc(size * size * 4);
  const radius = size * 0.22;

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const idx = (y * size + x) * 4;
      // Rounded square mask
      const dx = Math.max(radius - x, 0, x - (size - 1 - radius));
      const dy = Math.max(radius - y, 0, y - (size - 1 - radius));
      const distCorner = Math.hypot(dx, dy);
      if (distCorner > radius) {
        rgba[idx + 3] = 0;
        continue;
      }

      const nx = x / size;
      const ny = y / size;

      // Deep slate gradient background
      let r = Math.round(11 + ny * 12);
      let g = Math.round(17 + ny * 18);
      let b = Math.round(32 + ny * 26);

      // Gauge arc centered at (0.5, 0.56)
      const gx = nx - 0.5;
      const gy = ny - 0.56;
      const gr = Math.hypot(gx, gy);
      const angle = Math.atan2(gy, gx); // -pi .. pi

      if (gr >= 0.24 && gr <= 0.34 && angle <= 0.2 && angle >= -Math.PI - 0.2) {
        if (angle < -2.1) {
          // Green segment
          r = 16; g = 185; b = 129;
        } else if (angle < -1.05) {
          // Amber segment
          r = 245; g = 158; b = 11;
        } else {
          // Red bloat segment
          r = 239; g = 68; b = 68;
        }
      }

      // 3 crisp vertical token bars at bottom
      const inBar1 = nx >= 0.28 && nx <= 0.36 && ny >= 0.60 && ny <= 0.80;
      const inBar2 = nx >= 0.46 && nx <= 0.54 && ny >= 0.52 && ny <= 0.80;
      const inBar3 = nx >= 0.64 && nx <= 0.72 && ny >= 0.66 && ny <= 0.80;
      if (inBar1) { r = 16; g = 185; b = 129; }
      if (inBar2) { r = 245; g = 158; b = 11; }
      if (inBar3) { r = 56; g = 189; b = 248; }

      rgba[idx] = r;
      rgba[idx + 1] = g;
      rgba[idx + 2] = b;
      rgba[idx + 3] = 255;
    }
  }

  return encodePng(size, size, rgba);
}

fs.mkdirSync(MEDIA_DIR, { recursive: true });
const outPath = path.join(MEDIA_DIR, 'icon.png');
fs.writeFileSync(outPath, renderIconPng(128));
console.log(`Generated ${outPath}`);
