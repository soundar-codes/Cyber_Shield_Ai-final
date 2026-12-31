"""Synthetic non-confidential document intelligence tests verifying separation of
privacy sensitivity (Aadhaar, PAN, bank statement, certificates) from scam risk.
"""
import json
import os
from pathlib import Path
from playwright.sync_api import sync_playwright
from active_protection import EXT_DIR, STUB_CHROME, make_pdf

CHROME_BIN = os.environ.get('SHELL_CHROME', '/usr/bin/google-chrome')


def main():
    fixtures = {
        'aadhaar': list(make_pdf('Government of India UIDAI Aadhaar Card. Name: Priya Demo. Aadhaar No: 4321 8765 1234. DOB: 01/01/1995.')),
        'bank_pan': list(make_pdf('Bank Statement for Savings Account A/C No 123456789012 IFSC SBIN0001234. PAN ABCDE1234F. Opening Balance Rs 12000. Closing Balance Rs 14500.')),
        'cert': list(make_pdf('Provisional Certificate of Bachelor of Engineering. University Registrar confirms CGPA 8.75.')),
        'scam_kyc': list(make_pdf('Update your PAN ABCDE1234F and Aadhaar 4321 8765 1234 immediately. Send OTP immediately via https://sbi-kyc-update.example/ or account will be suspended.')),
    }

    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME_BIN, headless=True)
        ctx = b.new_context()
        pg = ctx.new_page()
        pg.add_init_script(STUB_CHROME)
        pg.route('https://ext.invalid/**', lambda r: r.fulfill(
            status=200,
            content_type='application/javascript' if r.request.url.endswith('.js') else 'text/html',
            body=(EXT_DIR / r.request.url[len('https://ext.invalid/'):]).read_bytes()
        ))
        pg.goto('https://ext.invalid/dashboard.html', wait_until='domcontentloaded')

        res = pg.evaluate("""async (fx) => {
            const { inspectFileBuffer } = await import('./docscan.js');
            return {
                aadhaar: await inspectFileBuffer({ buffer: new Uint8Array(fx.aadhaar), filename: 'synthetic-aadhaar.pdf', mime: 'application/pdf' }),
                bank_pan: await inspectFileBuffer({ buffer: new Uint8Array(fx.bank_pan), filename: 'synthetic-statement.pdf', mime: 'application/pdf' }),
                cert: await inspectFileBuffer({ buffer: new Uint8Array(fx.cert), filename: 'degree-certificate.pdf', mime: 'application/pdf' }),
                scam_kyc: await inspectFileBuffer({ buffer: new Uint8Array(fx.scam_kyc), filename: 'kyc-scam.pdf', mime: 'application/pdf' }),
            };
        }""", fixtures)

        # 1. Synthetic Aadhaar -> SAFE scamRisk, sensitive_personal_document privacySensitivity, redacted excerpt
        a = res['aadhaar']
        assert a['scamRisk'] == 'SAFE' and a['status'] == 'SAFE', a
        assert a['privacySensitivity'] == 'sensitive_personal_document' and a['privacyCategory'] == 'identity_document', a
        assert a['scanCompleteness'] == 'complete', a
        assert '4321 8765 1234' not in a['excerpt'], a['excerpt']

        # 2. Synthetic Bank Statement + PAN -> SAFE scamRisk, sensitive_personal_document, redacted excerpt
        bp = res['bank_pan']
        assert bp['scamRisk'] == 'SAFE' and bp['status'] == 'SAFE', bp
        assert bp['privacySensitivity'] == 'sensitive_personal_document', bp
        assert 'ABCDE1234F' not in bp['excerpt'] and '123456789012' not in bp['excerpt'], bp['excerpt']

        # 3. Synthetic Certificate -> SAFE scamRisk, academic_certificate
        c = res['cert']
        assert c['scamRisk'] == 'SAFE' and c['privacySensitivity'] == 'sensitive_personal_document' and c['privacyCategory'] == 'academic_certificate', c

        # 4. Fraudulent KYC PDF with PAN/Aadhaar lure + OTP + phishing URL -> SUSPICIOUS scamRisk AND sensitive_personal_document
        sk = res['scam_kyc']
        assert sk['scamRisk'] == 'SUSPICIOUS' and sk['privacySensitivity'] == 'sensitive_personal_document', sk
        assert sk['scanCompleteness'] == 'complete' and len(sk['pages']) == 1, sk
        assert len(sk['recommendedActions']) >= 2, sk

        print(json.dumps({
            'docIntelligenceTests': 'PASS',
            'aadhaarScamRisk': a['scamRisk'],
            'aadhaarPrivacy': a['privacySensitivity'],
            'bankPanScamRisk': bp['scamRisk'],
            'certScamRisk': c['scamRisk'],
            'scamKycScamRisk': sk['scamRisk'],
        }, indent=2))
        b.close()


if __name__ == '__main__':
    main()
