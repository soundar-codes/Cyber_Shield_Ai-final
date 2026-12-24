"""Acceptance tests 1-15 for active link protection, pre-download inspection,
local document/QR scanning, and privacy guarantees.
"""
import hashlib
import io
import json
import os
import struct
import zlib
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EXT_DIR = ROOT / 'apps/browser-extension'
AUTO_JS = (EXT_DIR / 'auto.js').read_text(encoding='utf-8')
CHROME_BIN = os.environ.get('SHELL_CHROME', '/usr/bin/google-chrome')


def make_pdf(text: str, encrypted: bool = False, corrupted: bool = False) -> bytes:
    if corrupted:
        return b'%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nstream\n\x00\xff\xfeTRUNCATED'
    esc = text.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')
    stream_data = f'BT /F1 12 Tf 72 720 Td ({esc}) Tj ET'.encode('latin1')
    comp = zlib.compress(stream_data)
    enc_entry = ' /Encrypt 5 0 R' if encrypted else ''
    body = (
        b'%PDF-1.4\n'
        b'1 0 obj\n<< /Type /Catalog /Pages 2 0 R' + enc_entry.encode() + b' >>\nendobj\n'
        b'2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n'
        b'3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>\nendobj\n'
        b'4 0 obj\n<< /Length ' + str(len(comp)).encode() + b' /Filter /FlateDecode >>\nstream\n' +
        comp + b'\nendstream\nendobj\n%%EOF\n'
    )
    return body


def make_zip(entries: dict[str, bytes], encrypted: bool = False) -> bytes:
    local_parts = []
    cd_parts = []
    offset = 0
    flags = 0x0001 if encrypted else 0x0000
    for name, data in entries.items():
        nb = name.encode('utf-8')
        comp = zlib.compressobj(wbits=-15)
        cdata = comp.compress(data) + comp.flush()
        crc = zlib.crc32(data) & 0xffffffff
        lh = struct.pack('<IHHHHHIIIHH', 0x04034b50, 20, flags, 8, 0, 0, crc, len(cdata), len(data), len(nb), 0)
        local_parts.append(lh + nb + cdata)
        cd = struct.pack('<IHHHHHHIIIHHHHHII', 0x02014b50, 20, 20, flags, 8, 0, 0, crc, len(cdata), len(data), len(nb), 0, 0, 0, 0, 0, offset)
        cd_parts.append(cd + nb)
        offset += len(lh) + len(nb) + len(cdata)
    cd_blob = b''.join(cd_parts)
    eocd = struct.pack('<IHHHHIIH', 0x06054b50, 0, 0, len(entries), len(entries), len(cd_blob), offset, 0)
    return b''.join(local_parts) + cd_blob + eocd


def make_docx(text: str) -> bytes:
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f'<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>'
    ).encode('utf-8')
    return make_zip({'word/document.xml': xml})


def make_png_with_text_chunk(width: int, height: int, rgba_bytes: bytes, text_chunk: str = '') -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack('>I', len(data)) + ctype + data + struct.pack('>I', zlib.crc32(ctype + data) & 0xffffffff)
    ihdr = struct.pack('>IIBBBBB', width, height, 8, 6, 0, 0, 0)
    rows = []
    stride = width * 4
    for y in range(height):
        rows.append(b'\x00' + rgba_bytes[y * stride:(y + 1) * stride])
    idat = zlib.compress(b''.join(rows))
    out = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr)
    if text_chunk:
        out += chunk(b'tEXt', b'Comment\x00' + text_chunk.encode('utf-8'))
    out += chunk(b'IDAT', idat) + chunk(b'IEND', b'')
    return out


# Minimal standard QR encoder for Version 3 (29x29), EC=L (55 data bytes, 15 EC bytes), Mask 0
def make_qr_png(payload: str, scale: int = 6) -> bytes:
    # GF(256) with poly 0x11d
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11d
    for i in range(255, 512):
        exp[i] = exp[i - 255]

    def gf_mul(a, b):
        return 0 if a == 0 or b == 0 else exp[log[a] + log[b]]

    # RS generator of degree 15
    gen = [1]
    for i in range(15):
        ng = [0] * (len(gen) + 1)
        for j, c in enumerate(gen):
            ng[j] ^= c
            ng[j + 1] ^= gf_mul(c, exp[i])
        gen = ng

    raw = payload.encode('utf-8')
    assert len(raw) <= 53
    bits = []
    def push(val, n):
        for b in range(n - 1, -1, -1):
            bits.append((val >> b) & 1)
    push(4, 4)  # Byte mode
    push(len(raw), 8)
    for byte in raw:
        push(byte, 8)
    push(0, min(4, 55 * 8 - len(bits)))
    while len(bits) % 8:
        bits.append(0)
    data_cw = [sum(bits[i + b] << (7 - b) for b in range(8)) for i in range(0, len(bits), 8)]
    pad = [0xec, 0x11]
    pi = 0
    while len(data_cw) < 55:
        data_cw.append(pad[pi % 2])
        pi += 1

    # RS remainder
    rem = data_cw + [0] * 15
    for i in range(55):
        factor = rem[i]
        if factor:
            for j in range(16):
                rem[i + j] ^= gf_mul(gen[j], factor)
    all_cw = data_cw + rem[55:]
    all_bits = [(cw >> b) & 1 for cw in all_cw for b in range(7, -1, -1)]

    N = 29  # Version 3
    grid = [[-1] * N for _ in range(N)]
    def set_finder(r0, c0):
        for r in range(-1, 8):
            for c in range(-1, 8):
                rr, cc = r0 + r, c0 + c
                if 0 <= rr < N and 0 <= cc < N:
                    in_outer = (0 <= r <= 6 and (c in (0, 6))) or (0 <= c <= 6 and (r in (0, 6)))
                    in_inner = 2 <= r <= 4 and 2 <= c <= 4
                    grid[rr][cc] = 1 if (in_outer or in_inner) else 0
    set_finder(0, 0)
    set_finder(0, N - 7)
    set_finder(N - 7, 0)
    # Alignment at (22, 22)
    for r in range(-2, 3):
        for c in range(-2, 3):
            grid[22 + r][22 + c] = 1 if (abs(r) == 2 or abs(c) == 2 or (r == 0 and c == 0)) else 0
    # Timing
    for i in range(8, N - 8):
        if grid[6][i] == -1: grid[6][i] = 1 if i % 2 == 0 else 0
        if grid[i][6] == -1: grid[i][6] = 1 if i % 2 == 0 else 0
    # Reserve format areas + dark module
    grid[N - 8][8] = 1
    fmt_bits = [(0x77c4 >> (14 - i)) & 1 for i in range(15)]  # EC=L (01), Mask=0 (000) -> 0x77c4
    tl_coords = [(8,0),(8,1),(8,2),(8,3),(8,4),(8,5),(8,7),(8,8),(7,8),(5,8),(4,8),(3,8),(2,8),(1,8),(0,8)]
    for i, (r, c) in enumerate(tl_coords):
        grid[r][c] = fmt_bits[i]
    for i in range(8):
        grid[8][N - 1 - i] = fmt_bits[i]
    for i in range(7):
        grid[N - 7 + i][8] = fmt_bits[8 + i]

    bi = 0
    dir_up = True
    for c in range(N - 1, 0, -2):
        if c == 6: c -= 1
        for step in range(N):
            r = N - 1 - step if dir_up else step
            for cc in (c, c - 1):
                if grid[r][cc] == -1:
                    bit = all_bits[bi] if bi < len(all_bits) else 0
                    bi += 1
                    grid[r][cc] = bit ^ (1 if (r + cc) % 2 == 0 else 0)
        dir_up = not dir_up

    quiet = 4
    dim = (N + 2 * quiet) * scale
    rgba = bytearray([255] * (dim * dim * 4))
    for r in range(N):
        for c in range(N):
            if grid[r][c] == 1:
                for dy in range(scale):
                    for dx in range(scale):
                        py = (r + quiet) * scale + dy
                        px = (c + quiet) * scale + dx
                        idx = (py * dim + px) * 4
                        rgba[idx] = rgba[idx + 1] = rgba[idx + 2] = 0
    return make_png_with_text_chunk(dim, dim, bytes(rgba))


STUB_CHROME = """
window.chrome = {
  runtime: {
    id: 'test-ext',
    sendMessage(msg, cb) {
      const resp = msg === 'lease' ? true : { ok: true };
      if (cb) setTimeout(() => cb(resp), 0);
      return Promise.resolve(resp);
    },
    onMessage: { addListener() {}, removeListener() {} },
    getURL(p) { return p; }
  }
};
"""


def main():
    outbound = []
    # Serve extension static modules over 127.0.0.1 route for ES module testing in browser
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME_BIN, headless=True)
        context = browser.new_context()
        page = context.new_page()
        page.add_init_script(STUB_CHROME)

        def handle_route(route):
            url = route.request.url
            if url.startswith('https://ext.invalid/'):
                rel = url[len('https://ext.invalid/'):]
                fp = EXT_DIR / rel
                if fp.exists():
                    ct = 'application/javascript' if rel.endswith('.js') else 'text/html'
                    return route.fulfill(status=200, content_type=ct, body=fp.read_bytes())
            if url.startswith('https://fixture.invalid/'):
                return route.fulfill(status=200, content_type='text/html', body="""<!doctype html><html><body>
                  <div id="msg1"><p>Your account will be suspended unless you verify now:
                    <a id="susp-link" href="https://paypa1-secure.example/login">Verify PayPal</a></p></div>
                  <div id="msg2"><p>Download offer letter:
                    <a id="dl-link" href="https://jobs.example/offer_letter.pdf.exe">offer_letter.pdf.exe</a></p></div>
                  <div id="msg3"><p>Official docs:
                    <a id="safe-link" href="https://example.org/docs">Read docs</a></p></div>
                </body></html>""")
            outbound.append(url)
            route.abort()

        page.route('**/*', handle_route)

        # Part A: File & QR Inspection (Tests 1-9, 13-15) via docscan.js
        page.goto('https://ext.invalid/dashboard.html', wait_until='domcontentloaded')

        fixtures = {
            't1_pdf_scam': list(make_pdf('Pay a registration fee before receiving your job offer.')),
            't2_docx_otp': list(make_docx('Send OTP immediately to unblock your bank account.')),
            't3_img_pay': list(make_png_with_text_chunk(32, 32, b'\xff' * (32 * 32 * 4), 'Scan QR to receive refund immediately. Pay processing fee now.')),
            't4_qr_url': list(make_qr_png('https://paypa1-secure.example/login')),
            't5_edu_pdf': list(make_pdf('Cybersecurity awareness training manual: never share your OTP or bank password even if a scam message claims urgency.')),
            't6_benign_inv': list(make_pdf('Invoice #4021 for cloud hosting services. Amount due: $24.00. Thank you for your business.')),
            't7_enc_zip': list(make_zip({'secret.txt': b'hidden'}, encrypted=True)),
            't9_bad_pdf': list(make_pdf('', corrupted=True)),
        }
        mal_bytes = b'MZ' + b'\x90' * 100
        mal_hash = hashlib.sha256(mal_bytes).hexdigest()

        results = page.evaluate("""async ({ fixtures, malBytes, malHash }) => {
            const { inspectFileBuffer } = await import('./docscan.js');
            const out = {};
            out.t1 = await inspectFileBuffer({ buffer: new Uint8Array(fixtures.t1_pdf_scam), filename: 'offer.pdf', mime: 'application/pdf' });
            out.t2 = await inspectFileBuffer({ buffer: new Uint8Array(fixtures.t2_docx_otp), filename: 'notice.docx', mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' });
            out.t3 = await inspectFileBuffer({
                buffer: new Uint8Array(fixtures.t3_img_pay),
                filename: 'payment.png',
                mime: 'image/png',
                ocrTextHook: async () => 'Pay processing fee of Rs 1500 immediately to claim your refund.'
            });
            out.t4 = await inspectFileBuffer({ buffer: new Uint8Array(fixtures.t4_qr_url), filename: 'qr.png', mime: 'image/png' });
            out.t5 = await inspectFileBuffer({ buffer: new Uint8Array(fixtures.t5_edu_pdf), filename: 'cybersecurity-awareness.pdf', mime: 'application/pdf' });
            out.t6 = await inspectFileBuffer({ buffer: new Uint8Array(fixtures.t6_benign_inv), filename: 'invoice-4021.pdf', mime: 'application/pdf' });
            out.t7 = await inspectFileBuffer({ buffer: new Uint8Array(fixtures.t7_enc_zip), filename: 'protected.zip', mime: 'application/zip' });
            out.t8 = await inspectFileBuffer({ buffer: new Uint8Array(16 * 1024 * 1024), filename: 'huge.pdf', mime: 'application/pdf' });
            out.t9 = await inspectFileBuffer({ buffer: new Uint8Array(fixtures.t9_bad_pdf), filename: 'broken.pdf', mime: 'application/pdf' });
            out.t13 = await inspectFileBuffer({ buffer: new Uint8Array(malBytes), filename: 'setup.exe', mime: 'application/x-msdownload', fileHashes: new Set([malHash]) });
            return out;
        }""", {'fixtures': fixtures, 'malBytes': list(mal_bytes), 'malHash': mal_hash})

        assert results['t1']['status'] == 'SUSPICIOUS', f"t1 failed: {results['t1']}"
        assert results['t1']['contentScanned'] is True
        assert results['t2']['status'] == 'SUSPICIOUS', f"t2 failed: {results['t2']}"
        assert results['t2']['contentScanned'] is True
        assert results['t3']['status'] == 'SUSPICIOUS' and results['t3']['ocrStatus'] == 'local_ocr_completed', f"t3 failed: {results['t3']}"
        assert results['t4']['status'] == 'SUSPICIOUS' and results['t4']['qrScanned'] is True and len(results['t4']['qrPayloads']) == 1, f"t4 failed: {results['t4']}"
        assert 'paypa1-secure.example' in results['t4']['qrPayloads'][0]['urls'][0], f"t4 URL mismatch: {results['t4']}"
        assert results['t5']['status'] == 'SAFE' and results['t5']['educationalContext'] is True, f"t5 failed: {results['t5']}"
        assert results['t6']['status'] == 'SAFE', f"t6 failed: {results['t6']}"
        assert results['t7']['stage'] == 'unable_to_inspect' and results['t7']['encrypted'] is True, f"t7 failed: {results['t7']}"
        assert results['t8']['stage'] == 'unable_to_inspect' and results['t8']['contentScanned'] is False, f"t8 failed: {results['t8']}"
        assert results['t9']['stage'] == 'scan_incomplete' and results['t9']['corrupted'] is True, f"t9 failed: {results['t9']}"
        assert results['t13']['status'] == 'SUSPICIOUS' and results['t13']['hashMatched'] is True and results['t13']['contentScanned'] is False, f"t13 failed: {results['t13']}"

        # Part B: Real-Time Click Interception & Pre-Download Gate (Tests 10-12, 14-15)
        context.set_offline(True)  # Verify Test 14: offline operation!
        page2 = context.new_page()
        page2.add_init_script(STUB_CHROME)
        page2.route('https://fixture.invalid/**', handle_route)
        page2.goto('https://fixture.invalid/', wait_until='domcontentloaded')
        page2.evaluate(AUTO_JS)
        page2.wait_for_selector('[data-cs-badge]', state='attached', timeout=5000)
        page2.wait_for_timeout(150)

        # Test 11: Dismiss earlier message alert, then click suspicious link -> MUST still intercept!
        if page2.locator('[data-cs-alert]').count() > 0:
            page2.keyboard.press('Escape')
            page2.wait_for_timeout(200)
        page2.click('#susp-link')
        page2.wait_for_selector('[data-cs-guard]', state='attached', timeout=3000)
        assert page2.url == 'https://fixture.invalid/', 'Navigation was not prevented!'
        # Dismiss guard via Escape
        page2.keyboard.press('Escape')
        page2.wait_for_timeout(100)
        assert page2.locator('[data-cs-guard]').count() == 0

        # Test 10: Click double-extension download link -> intercepted before download!
        page2.click('#dl-link')
        page2.wait_for_selector('[data-cs-guard]', state='attached', timeout=3000)
        assert page2.url == 'https://fixture.invalid/'
        page2.keyboard.press('Escape')
        page2.wait_for_timeout(100)

        # Test 12: Safe link whose href is mutated to malicious URL immediately before click -> caught live!
        page2.evaluate("""() => {
            const a = document.getElementById('safe-link');
            a.setAttribute('href', 'https://sbi-kyc-update.example/verify');
        }""")
        page2.click('#safe-link')
        page2.wait_for_selector('[data-cs-guard]', state='attached', timeout=3000)
        assert page2.url == 'https://fixture.invalid/'

        assert len(outbound) == 0, f'Unexpected outbound requests: {outbound}'

        print(json.dumps({
            'all15Tests': 'PASS',
            'outboundRequests': len(outbound),
            'timingsMs': {
                'pdfScam': results['t1']['durationMs'],
                'docxOtp': results['t2']['durationMs'],
                'qrDecode': results['t4']['durationMs'],
                'eduPdf': results['t5']['durationMs'],
            }
        }, indent=2))
        browser.close()


if __name__ == '__main__':
    main()
