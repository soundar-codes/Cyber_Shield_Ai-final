# Known Limitations

1. Android APK rebuild blocked on this host due to missing Android SDK (`ANDROID_HOME`) and Gradle.
2. Bundled `reputation-db.json` holds 500 popup domains + 250 OpenPhish domains (250 static DNR rules).
3. `worker.js` GitHub signed feed URL returns HTTP 404 until `threat-feed` branch is published.
4. URLhaus `text_recent` returns HTTP 410 (Auth-Key required).
5. No live scam-text API is connected.
