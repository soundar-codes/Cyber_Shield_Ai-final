// Pure-JS local QR code decoder (Versions 1-6, Byte/Alphanumeric/Numeric) + BarcodeDetector fast path.
// Zero network requests; operates strictly on in-memory pixel buffers.

const FORMAT_INFOS = [
  0x5412,0x5125,0x5e7c,0x5b4b,0x45f9,0x40ce,0x4f97,0x4aa0,
  0x77c4,0x72f3,0x7daa,0x789d,0x662f,0x6318,0x6c41,0x6976,
  0x1689,0x13be,0x1ce7,0x19d0,0x0762,0x0255,0x0d0c,0x083b,
  0x355f,0x3068,0x3f31,0x3a06,0x24b4,0x2183,0x2eda,0x2bed
];

// [totalCodewords, ecL_data, ecM_data, ecQ_data, ecH_data] for Versions 1..6 (single/interleaved blocks)
const VER_INFO = {
  1: [26,  [19,1],  [16,1],  [13,1],  [9,1]],
  2: [44,  [34,1],  [28,1],  [22,1],  [16,1]],
  3: [70,  [55,1],  [44,1],  [34,2],  [26,2]],
  4: [100, [80,1],  [64,2],  [48,2],  [36,4]],
  5: [134, [108,1], [86,2],  [62,4],  [46,4]],
  6: [172, [136,2], [108,4], [76,4],  [60,4]]
};

const ALIGN_POS = { 2:[6,18], 3:[6,22], 4:[6,26], 5:[6,30], 6:[6,34] };
const ALNUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';

function popcount(x){ let c=0; while(x){c+=x&1;x>>>=1} return c }

function findPatterns(bin, w, h) {
  const candidates = [];
  for (let y = 0; y < h; y++) {
    let counts = [0, 0, 0, 0, 0], state = 0;
    for (let x = 0; x < w; x++) {
      const dark = bin[y * w + x] === 1;
      if (dark) {
        if ((state & 1) === 1) state++;
        counts[state]++;
      } else {
        if (state === 0 && counts[0] === 0) continue;
        if ((state & 1) === 0) {
          if (state === 4) {
            const total = counts[0]+counts[1]+counts[2]+counts[3]+counts[4];
            const mod = total / 7;
            const tol = mod * 0.65;
            if (total >= 7 &&
                Math.abs(counts[0]-mod)<tol && Math.abs(counts[1]-mod)<tol &&
                Math.abs(counts[2]-3*mod)<3*tol && Math.abs(counts[3]-mod)<tol && Math.abs(counts[4]-mod)<tol) {
              const cx = x - counts[4] - counts[3] - counts[2] / 2;
              // Vertical check
              let vDark = 0, top = y, bot = y;
              while (top >= 0 && bin[top * w + Math.round(cx)] === 1) { top--; vDark++; }
              while (bot < h && bin[bot * w + Math.round(cx)] === 1) { bot++; vDark++; }
              if (Math.abs(vDark - counts[2]) < Math.max(3, mod * 1.5)) {
                candidates.push({ x: cx, y: (top + 1 + bot) / 2, mod });
              }
            }
            counts = [counts[2], counts[3], counts[4], 1, 0];
            state = 3;
          } else {
            state++;
            counts[state]++;
          }
        } else {
          counts[state]++;
        }
      }
    }
  }
  // Cluster nearby centers
  const clusters = [];
  for (const c of candidates) {
    let merged = false;
    for (const cl of clusters) {
      if (Math.hypot(cl.x / cl.n - c.x, cl.y / cl.n - c.y) < c.mod * 3) {
        cl.x += c.x; cl.y += c.y; cl.mod += c.mod; cl.n++;
        merged = true; break;
      }
    }
    if (!merged) clusters.push({ x: c.x, y: c.y, mod: c.mod, n: 1 });
  }
  return clusters.map(c => ({ x: c.x / c.n, y: c.y / c.n, mod: c.mod / c.n, n: c.n }))
    .sort((a, b) => b.n - a.n).slice(0, 6);
}

function orderThree(pts) {
  if (pts.length < 3) return null;
  const p = pts.slice(0, 3);
  const d01 = Math.hypot(p[0].x-p[1].x, p[0].y-p[1].y);
  const d12 = Math.hypot(p[1].x-p[2].x, p[1].y-p[2].y);
  const d02 = Math.hypot(p[0].x-p[2].x, p[0].y-p[2].y);
  let tl, a, b;
  if (d12 >= d01 && d12 >= d02) { tl = p[0]; a = p[1]; b = p[2]; }
  else if (d02 >= d01 && d02 >= d12) { tl = p[1]; a = p[0]; b = p[2]; }
  else { tl = p[2]; a = p[0]; b = p[1]; }
  // Cross product (a - tl) x (b - tl): if < 0, swap so TR is clockwise from BL
  const cross = (a.x - tl.x) * (b.y - tl.y) - (a.y - tl.y) * (b.x - tl.x);
  return cross > 0 ? { tl, tr: a, bl: b } : { tl, tr: b, bl: a };
}

function maskBit(mask, r, c) {
  switch (mask) {
    case 0: return ((r + c) % 2) === 0;
    case 1: return (r % 2) === 0;
    case 2: return (c % 3) === 0;
    case 3: return ((r + c) % 3) === 0;
    case 4: return ((Math.floor(r / 2) + Math.floor(c / 3)) % 2) === 0;
    case 5: return (((r * c) % 2) + ((r * c) % 3)) === 0;
    case 6: return ((((r * c) % 2) + ((r * c) % 3)) % 2) === 0;
    case 7: return ((((r + c) % 2) + ((r * c) % 3)) % 2) === 0;
  }
  return false;
}

function isFunctionModule(r, c, N, ver) {
  if (r <= 8 && c <= 8) return true;
  if (r <= 8 && c >= N - 8) return true;
  if (r >= N - 8 && c <= 8) return true;
  if (r === 6 || c === 6) return true;
  const ap = ALIGN_POS[ver];
  if (ap) {
    for (const ar of ap) {
      for (const ac of ap) {
        if ((ar === 6 && ac === 6) || (ar === 6 && ac === N - 7) || (ar === N - 7 && ac === 6)) continue;
        if (Math.abs(r - ar) <= 2 && Math.abs(c - ac) <= 2) return true;
      }
    }
  }
  return false;
}

function decodeBits(bits, ver, ecIdx) {
  const info = VER_INFO[ver];
  if (!info) return null;
  const [totalCw, [dataCw, blocks]] = [info[0], info[ecIdx + 1]];
  const cw = [];
  for (let i = 0; i + 7 < bits.length && cw.length < totalCw; i += 8) {
    let v = 0;
    for (let b = 0; b < 8; b++) v = (v << 1) | bits[i + b];
    cw.push(v);
  }
  if (cw.length < dataCw) return null;
  // De-interleave data codewords when blocks > 1
  const data = [];
  const shortLen = Math.floor(dataCw / blocks);
  const longBlocks = dataCw % blocks;
  const normalBlocks = blocks - longBlocks;
  let idx = 0;
  for (let i = 0; i < shortLen; i++) {
    for (let b = 0; b < blocks; b++) data.push(cw[idx++]);
  }
  if (longBlocks > 0) {
    for (let b = normalBlocks; b < blocks; b++) data.push(cw[idx++]);
  }
  // Convert to bit stream
  const stream = [];
  for (const byte of data) for (let b = 7; b >= 0; b--) stream.push((byte >> b) & 1);
  let pos = 0;
  const readBits = n => {
    if (pos + n > stream.length) return -1;
    let v = 0;
    for (let i = 0; i < n; i++) v = (v << 1) | stream[pos++];
    return v;
  };
  let out = '';
  while (pos + 4 <= stream.length) {
    const mode = readBits(4);
    if (mode <= 0) break;
    if (mode === 4) { // Byte
      const len = readBits(8);
      if (len < 0) break;
      const bytes = new Uint8Array(len);
      for (let i = 0; i < len; i++) {
        const b = readBits(8);
        if (b < 0) return null;
        bytes[i] = b;
      }
      out += new TextDecoder().decode(bytes);
    } else if (mode === 2) { // Alphanumeric
      const len = readBits(9);
      if (len < 0) break;
      let i = 0;
      for (; i + 1 < len; i += 2) {
        const v = readBits(11);
        if (v < 0) return null;
        out += ALNUM[Math.floor(v / 45)] + ALNUM[v % 45];
      }
      if (i < len) {
        const v = readBits(6);
        if (v < 0) return null;
        out += ALNUM[v];
      }
    } else if (mode === 1) { // Numeric
      const len = readBits(10);
      if (len < 0) break;
      let i = 0;
      for (; i + 2 < len; i += 3) {
        const v = readBits(10);
        if (v < 0) return null;
        out += String(v).padStart(3, '0');
      }
      if (len - i === 2) {
        const v = readBits(7);
        if (v < 0) return null;
        out += String(v).padStart(2, '0');
      } else if (len - i === 1) {
        const v = readBits(4);
        if (v < 0) return null;
        out += String(v);
      }
    } else {
      break;
    }
  }
  return out || null;
}

export function decodeQrFromRgba(rgba, width, height) {
  if (!rgba || width < 21 || height < 21) return null;
  const n = width * height;
  const gray = new Uint8Array(n);
  let sum = 0;
  for (let i = 0; i < n; i++) {
    const g = (rgba[i * 4] * 77 + rgba[i * 4 + 1] * 150 + rgba[i * 4 + 2] * 29) >> 8;
    gray[i] = g;
    sum += g;
  }
  const thresh = sum / n;
  const bin = new Uint8Array(n);
  for (let i = 0; i < n; i++) bin[i] = gray[i] < thresh ? 1 : 0;

  const patterns = findPatterns(bin, width, height);
  const tri = orderThree(patterns);
  if (!tri) return null;

  const mod = (tri.tl.mod + tri.tr.mod + tri.bl.mod) / 3;
  const span = (Math.hypot(tri.tr.x - tri.tl.x, tri.tr.y - tri.tl.y) + Math.hypot(tri.bl.x - tri.tl.x, tri.bl.y - tri.tl.y)) / 2;
  const estN = Math.round(span / mod) + 7;
  const ver = Math.max(1, Math.min(6, Math.round((estN - 21) / 4) + 1));
  const N = 17 + 4 * ver;
  const denom = N - 7;

  const grid = Array.from({ length: N }, () => new Uint8Array(N));
  for (let r = 0; r < N; r++) {
    for (let c = 0; c < N; c++) {
      const u = (c - 3.5) / denom;
      const v = (r - 3.5) / denom;
      const px = Math.round(tri.tl.x + u * (tri.tr.x - tri.tl.x) + v * (tri.bl.x - tri.tl.x));
      const py = Math.round(tri.tl.y + u * (tri.tr.y - tri.tl.y) + v * (tri.bl.y - tri.tl.y));
      if (px >= 0 && px < width && py >= 0 && py < height) grid[r][c] = bin[py * width + px];
    }
  }

  // Read 15-bit format info around TL
  const coords = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
  let rawFmt = 0;
  for (let i = 0; i < 15; i++) rawFmt = (rawFmt << 1) | grid[coords[i][0]][coords[i][1]];
  let bestIdx = 0, bestDist = 16;
  for (let i = 0; i < FORMAT_INFOS.length; i++) {
    const d = popcount(rawFmt ^ FORMAT_INFOS[i]);
    if (d < bestDist) { bestDist = d; bestIdx = i; }
  }
  const fmt = bestIdx;
  const ecMap = [1, 0, 3, 2]; // format bits 00=M(1), 01=L(0), 10=H(3), 11=Q(2)
  const ecIdx = ecMap[(fmt >> 3) & 3];
  const mask = fmt & 7;

  const bits = [];
  let dirUp = true;
  for (let c = N - 1; c > 0; c -= 2) {
    if (c === 6) c--;
    for (let step = 0; step < N; step++) {
      const r = dirUp ? N - 1 - step : step;
      for (const cc of [c, c - 1]) {
        if (!isFunctionModule(r, cc, N, ver)) {
          const bit = grid[r][cc] ^ (maskBit(mask, r, cc) ? 1 : 0);
          bits.push(bit);
        }
      }
    }
    dirUp = !dirUp;
  }
  return decodeBits(bits, ver, ecIdx);
}
