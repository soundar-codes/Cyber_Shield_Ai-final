"""Source guards only, not an Android build."""
from pathlib import Path
from xml.etree import ElementTree
root=Path('apps/android/app/src/main')
m=ElementTree.parse(root/'AndroidManifest.xml')
ns='{http://schemas.android.com/apk/res/android}'
assert {e.get(ns+"name") for e in m.findall("uses-permission")}=={"android.permission."+n for n in ["RECORD_AUDIO","FOREGROUND_SERVICE","FOREGROUND_SERVICE_MICROPHONE","POST_NOTIFICATIONS"]}
assert m.find("application/service[@android:name='.Listen']",{"android":ns[1:-1]}).get(ns+"exported")=="false"
assert m.find('application').get(ns+'allowBackup')=='false'
assert m.find('application/service').get(ns+'permission')=='android.permission.BIND_SCREENING_SERVICE'
code=next(root.rglob('Screen.kt')).read_text()
assert 'setDisallowCall(false)' in code and 'DIRECTION_INCOMING' in code
assert all(word not in code for word in ['.handle','Log.','setRejectCall','setSilenceCall','setDisallowCall(true)'])
print('Source guards passed. Run separate APK and device checks.')
