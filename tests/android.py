"""Static Android source policy guards, not APK, device, or runtime evidence."""
from pathlib import Path
from xml.etree import ElementTree as ET

root = Path('apps/android/app/src/main')
ns = '{http://schemas.android.com/apk/res/android}'
manifest = ET.parse(root / 'AndroidManifest.xml')
app = manifest.find('application')
assert app is not None

# Exact allowlist: changes to permissions require a deliberate policy review.
expected = {
    'RECORD_AUDIO', 'POST_NOTIFICATIONS', 'FOREGROUND_SERVICE',
    'FOREGROUND_SERVICE_MICROPHONE', 'FOREGROUND_SERVICE_SPECIAL_USE',
    'INTERNET', 'ACCESS_NETWORK_STATE', 'RECEIVE_BOOT_COMPLETED',
}
assert {e.get(ns+'name') for e in manifest.findall('uses-permission')} == {
    'android.permission.' + p for p in expected
}
for key in ('allowBackup', 'fullBackupContent', 'usesCleartextTraffic'):
    assert app.get(ns+key) == 'false', key
assert app.get(ns+'dataExtractionRules') == '@xml/no_transfer'
assert app.get(ns+'networkSecurityConfig') == '@xml/network_security_config'

def components(parent, tag):
    return {e.get(ns+'name'): e for e in parent.findall(tag)}

def guarded(node, exported, permission=None):
    assert node.get(ns+'exported') == exported
    assert node.get(ns+'permission') == permission

activities = components(app, 'activity')
assert set(activities) == {'.Home', '.SafeBrowserActivity'}
for e in activities.values():
    guarded(e, 'true')
services = components(app, 'service')
assert set(services) == {'.Screen', '.Listen', '.ShieldVpnService'}
guarded(services['.Screen'], 'true', 'android.permission.BIND_SCREENING_SERVICE')
guarded(services['.Listen'], 'false')
assert services['.Listen'].get(ns+'foregroundServiceType') == 'microphone'
guarded(services['.ShieldVpnService'], 'false', 'android.permission.BIND_VPN_SERVICE')
assert services['.ShieldVpnService'].get(ns+'foregroundServiceType') == 'specialUse'
receivers = components(app, 'receiver')
assert set(receivers) == {'.BootReceiver'}
guarded(receivers['.BootReceiver'], 'false')
assert not app.findall('provider') and not app.findall('activity-alias')
advanced = ET.parse(root.parent / 'advanced/AndroidManifest.xml')
assert not advanced.findall('uses-permission')
advanced_app = advanced.find('application')
assert advanced_app is not None
assert not any(advanced_app.get(ns+k) is not None for k in
               ('allowBackup', 'usesCleartextTraffic', 'networkSecurityConfig'))
advanced_services = components(advanced_app, 'service')
assert set(advanced_services) == {'.NotificationShieldService'}
guarded(advanced_services['.NotificationShieldService'], 'true',
        'android.permission.BIND_NOTIFICATION_LISTENER_SERVICE')
assert all(e.tag == 'service' for e in advanced_app)

# Only debug/local fixture domains may use HTTP; release must deny cleartext.
for flavor in ('main', 'release'):
    tree = ET.parse(root.parent / flavor / 'res/xml/network_security_config.xml')
    assert tree.find('base-config').get('cleartextTrafficPermitted') == 'false'
    configs = tree.findall('.//domain-config')
    if flavor == 'release':
        assert not configs
    else:
        assert all(c.get('cleartextTrafficPermitted') == 'true' for c in configs)
        domains = tree.findall('.//domain')
        assert {d.text for d in domains} == {'10.0.2.2', '127.0.0.1', 'localhost'}
        assert all(d.get('includeSubdomains') == 'false' for d in domains)
rules = ET.parse(root / 'res/xml/no_transfer.xml')
required = {'root','file','database','sharedpref','external','device_root',
            'device_file','device_database','device_sharedpref'}
for mode in ('cloud-backup', 'device-transfer'):
    assert {e.get('domain') for e in rules.findall(f'{mode}/exclude')
            if e.get('path') == '.'} == required

def source(name):
    return next(root.rglob(name)).read_text()

screen = source('Screen.kt')
store = source('BrowserStore.kt')
assert 'DIRECTION_INCOMING' in screen
assert 'setDisallowCall(false)' in screen
assert screen.index('getCallAllowlist(this)') < screen.index('getCallBlocklist(this)')
assert 'val shouldDisallow = isBlocklisted || (verdict.risk == "HIGH" && BrowserStore.isBlockHighRiskCalls(this))' in screen
assert '.setDisallowCall(shouldDisallow)' in screen and '.setRejectCall(shouldDisallow)' in screen
assert 'getBoolean("block_high_calls", false)' in store
assert 'indicator = verdict.maskedNumber' in screen
assert 'Log.' not in screen and 'indicator = rawNumber' not in screen
assert 'setDisallowCall(true)' not in screen and 'setRejectCall(true)' not in screen
assert 'digits.takeLast(4)' in source('CallReputation.kt')

boot = source('BootReceiver.kt')
assert boot.index('isProtectionDesired(context)') < boot.index('ShieldVpnService.start(context)')
assert boot.index('VpnService.prepare(context) == null') < boot.index('ShieldVpnService.start(context)')
listen = source('Listen.kt')
assert 'intent?.action!="start" || !visible || !running.value' in listen
assert 'checkSelfPermission(android.Manifest.permission.RECORD_AUDIO)' in listen
web = source('SafeBrowserActivity.kt')
for guard in ('settings.allowFileAccess = false', 'settings.allowContentAccess = false',
              'WebSettings.MIXED_CONTENT_NEVER_ALLOW',
              'settings.javaScriptCanOpenWindowsAutomatically = false', 'handler?.cancel()'):
    assert guard in web, guard
assert 'handler?.proceed()' not in web and 'addJavascriptInterface(' not in web
print('Android static policy guards passed (permissions, components, backup, TLS, consent, call rules). APK/device checks separate.')
