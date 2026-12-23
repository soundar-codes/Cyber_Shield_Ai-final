# Private laboratory • Ubuntu 24.04 x86-64

Use only synthetic fixtures and an isolated emulator. Never execute historical extension, hosting or deployment instructions. These commands assume local GitHub read access and a new checkout. The standalone bundle contains all development commits since f100e53. If using the ZIP instead of the standalone download, extract it and set BUNDLE to the absolute extracted CyberShield-49.bundle path.

## Restore without modifying main

    cd "$HOME"
    BUNDLE="$HOME/Downloads/CyberShield-49.bundle"
    git clone https://github.com/soundar-codes/Cyber_Shield_Ai-final.git CyberShield-lab
    cd CyberShield-lab
    branch=feat/cybershield-ecosystem
    git bundle verify "$BUNDLE" &&
    git fetch "$BUNDLE" "refs/heads/$branch:refs/heads/$branch" &&
    git switch "$branch" &&
    git merge-base --is-ancestor c6d7e823234e49afba24634f45a5c0bb41a337e7 HEAD &&
    git rev-parse HEAD

In an existing clean 42- or 45-commit checkout instead, set BUNDLE as above and use

    git switch feat/cybershield-ecosystem &&
    git bundle verify "$BUNDLE" &&
    git fetch "$BUNDLE" refs/heads/feat/cybershield-ecosystem &&
    git merge --ff-only FETCH_HEAD

## Dependencies and local tests

    sudo apt-get update
    sudo apt-get install -y python3-venv python3-pip openjdk-17-jdk git curl unzip libpsl-dev ffmpeg
    cd "$HOME/CyberShield-lab"
    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r ml/requirements.txt pyarrow==25.0.1 playwright==1.62.0
    python -m playwright install --with-deps chromium
    mkdir -p "$HOME/.local/cs-tools"
    curl -fsSL https://nodejs.org/dist/v24.24.0/node-v24.24.0-linux-x64.tar.xz -o /tmp/cs-node.tar.xz
    curl -fsSL https://nodejs.org/dist/v24.24.0/SHASUMS256.txt -o /tmp/cs-node-sha
    grep ' node-v24.24.0-linux-x64.tar.xz$' /tmp/cs-node-sha | sed 's@node-v24.24.0-linux-x64.tar.xz@/tmp/cs-node.tar.xz@' | sha256sum -c - && tar -xf /tmp/cs-node.tar.xz -C "$HOME/.local/cs-tools"
    export PATH="$HOME/.local/cs-tools/node-v24.24.0-linux-x64/bin:$PATH"
    bash tests/check.sh
    for test in renderer dashboard sites adapters panel; do python "tests/$test.py" || break; done
    out=$(mktemp -d)
    javac --release 17 -d "$out" apps/android/app/src/main/java/org/cybershield/lab/AudioWindow.java tests/AudioTest.java
    java -cp "$out" AudioTest

The BLOCKED line in check.sh is expected. Re-establish PATH and activate the venv in each terminal. Browser tests use the local Playwright executable by default. On an isolated host or disposable VM with internet egress blocked after installation run both installed checks individually. No assertion of successful installation here.

    CS_OFFLINE_VM=1 bash tests/ubuntu-browser.sh

For a manual toolbar test launch a fresh Chromium profile. Copy only the extension folder to the VM. Keep sync off. Chrome may require Load unpacked at chrome://extensions.

    chromium_bin=$(python -c 'from playwright.sync_api import sync_playwright; p=sync_playwright().start(); print(p.chromium.executable_path); p.stop()')
    ext="$PWD/apps/browser-extension"
    profile=$(mktemp -d)
    "$chromium_bin" --user-data-dir="$profile" --disable-sync --disable-background-networking --disable-extensions-except="$ext" --load-extension="$ext" --log-net-log="$profile/netlog.json" --net-log-capture-mode=Everything

Only use synthetic data in this disposable profile. Inspect netlog locally, never upload it. Test popup grant, panel check, start, stop, navigation, extension reload and restart. Check bodies in DevTools as well as headers, profile databases and crash artifacts. See TEST_REPORT.md. No production permission to browse real chats.

## Observe automatic protection

After dependency installation, disconnect the disposable VM from the network. Keep browser sandboxing on. Run this command from the restored project with the venv active.

    CS_OFFLINE_VM=1 npm run watch

This opens a fresh visible Chromium profile and serves the synthetic demo via request interception. It never connects to your existing services. In the Extensions menu choose CyberShield AI, then Allow all sites and approve the broad HTTP and HTTPS permission only inside this isolated profile. Close the popup. The runner checks the actual accessibility tree for cards, restarts and asks you to turn monitoring off. A passing result still needs the separate privacy suite. If Chromium reports No usable sandbox, stop and use a clean supported desktop VM or the distro-supported sandboxed browser with Load unpacked. Never disable sandboxing or AppArmor.

For a manual run use separate terminals from the repo root.

    npm run demo
    npm run admin

If ports are occupied, leave existing processes alone. Use the isolated VM. Visit http://127.0.0.1:8080/ and http://127.0.0.1:8765/ respectively. Unzip the extension ZIP to a new folder, open chrome://extensions in the disposable profile, enable Developer mode, Load unpacked and choose the directory containing manifest.json. Remove the older preview from that disposable profile to avoid duplicate test results. Reload the demo page and grant access using the toolbar. If a browser does not support unpacked extensions, use Chromium distributed by Playwright.

The optional permission covers HTTP and HTTPS sites across the profile. Use only the disposable profile with synthetic pages. Automatic checks run in supported top-level pages after enabling. Exclude individual hosts in the popup. Stop the manual panel separately. Turn off and remove the extension in the disposable profile after testing. A page without warnings may still contain scams.

For a local rebuild and fixture run use

    python tests/build_auto.py
    npm test
    python tests/automatic.py "$(mktemp -d)"
    git archive -o "$HOME/CyberShield-local.zip" HEAD:apps/browser-extension

The archive uses committed sources only. The automatic renderer test uses mocked extension permissions. Never run the consent runner against real messages.

## Private research only

Read docs/RESULTS42.md first. Use public assets only, outside synced folders. Execute from the project root in the activated venv. Budget several GB for downloads. On memory-constrained machines run one model at a time. Repeat the training command after interruption to resume at the last saved epoch.

    umask 077
    export CS_DATA="$HOME/CyberShield-private"
    mkdir -p "$CS_DATA/web"
    python -m pip install torch==2.8.0 --index-url https://download.pytorch.org/whl/cpu
    python -m pip install transformers==4.57.3 safetensors==0.8.0 onnx==1.24.0 onnxruntime==1.32.0 psutil==7.2.2
    python ml/lab/acquire.py "$CS_DATA" text
    python ml/lab/classical.py "$CS_DATA" > "$CS_DATA/classical.json"
    for model in mini distil multi; do python ml/lab/train.py "$CS_DATA" "$model" || break; done
    OPENBLAS_NUM_THREADS=1 python ml/lab/compare_text.py "$CS_DATA"
    python ml/lab/pick_model.py "$CS_DATA"
    python ml/lab/export_lab.py "$CS_DATA"
    npm install --prefix "$CS_DATA/web" --ignore-scripts --no-audit --no-fund @huggingface/transformers@3.7.2 onnxruntime-web@1.22.0
    python ml/lab/browser_lab.py "$CS_DATA" fp
    python ml/lab/browser_lab.py "$CS_DATA" int8

The INT8 parity check is expected to fail. Do not relax tolerance. Use the archived external.json instead of invoking --final again. Use only the development ablation below. Do not run the retired holdout report or audit again. Datasets are offline inputs. Never visit recorded URLs.

    python ml/lab/acquire.py "$CS_DATA" urls
    OPENBLAS_NUM_THREADS=1 python ml/lab/hybrid_url.py "$CS_DATA"
    python ml/lab/export_lab.py "$CS_DATA" --compact
    python ml/lab/browser_lab.py "$CS_DATA" fp --compact
    python ml/lab/browser_lab.py "$CS_DATA" int8 --compact

See INTAKE.md for metadata commands and exclusions.

## Reading privacy results

After installing dependencies, detach the network adapter in a disposable Ubuntu VM. Do not run on a personal Chrome profile. With the venv activated and Node on PATH, run

    cd "$HOME/CyberShield-lab"
    CS_OFFLINE_VM=1 bash tests/ubuntu-browser.sh

Read summary.md and summary.json in the printed private cs-evidence directory. The flag is an operator acknowledgment, not a firewall. Preflight only uses bash tests/ubuntu-browser.sh --preflight and deliberately exits nonzero for missing coverage. A full successful automated run should report PASS including the declared service worker. An unrelated Chromium background destination can fail the strict test. Investigate locally. Never suppress it or share raw logs. If Chromium is missing, install Playwright Chromium in the setup VM before disconnecting. For socket denial use a normal Ubuntu VM with working local IPC. Do not disable sandboxing. Extension pages and permission-instrumented injection cannot attest a real toolbar action. Repeat the manual checks above. The release flag remains blocked even if all automated checks pass.

## Admin report on loopback only

    python apps/admin-dashboard/report.py
    npm run admin

Open http://127.0.0.1:8765/ on the same machine. Read-only metadata. Optionally set CS_STAGING_DB to the absolute path of a synthetic staging database before startup. No live broker, telemetry or production server.

## Android debug lab

    cd "$HOME/CyberShield-lab"
    export CS_DATA="$HOME/CyberShield-private"
    mkdir -p "$CS_DATA"
    python3 ml/lab/acquire.py "$CS_DATA" speech
    python3 ml/lab/voice_assets.py "$CS_DATA/voice.zip"
    export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
    export ANDROID_HOME="$HOME/Android/Sdk"
    export PATH="$JAVA_HOME/bin:$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
    mkdir -p "$ANDROID_HOME/cmdline-tools" "$HOME/.local/cs-tools"
    tmp=$(mktemp -d)
    curl -fsSL https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip -o "$tmp/tools.zip"
    unzip -q "$tmp/tools.zip" -d "$tmp"
    test -d "$ANDROID_HOME/cmdline-tools/latest" || mv "$tmp/cmdline-tools" "$ANDROID_HOME/cmdline-tools/latest"
    sdkmanager --licenses
    sdkmanager 'platforms;android-35' 'build-tools;35.0.0' 'platform-tools' 'emulator' 'system-images;android-35;google_apis;x86_64'
    curl -fsSL https://downloads.gradle.org/distributions/gradle-8.11.1-bin.zip -o "$tmp/gradle.zip"
    echo "f397b287023acdba1e9f6fc5ea72d22dd63669d59ed4a289a29b1a76eee151c6  $tmp/gradle.zip" | sha256sum -c - && unzip -qn "$tmp/gradle.zip" -d "$HOME/.local/cs-tools"
    cd "$HOME/CyberShield-lab/apps/android"
    "$HOME/.local/cs-tools/gradle-8.11.1/bin/gradle" --no-daemon :app:assembleDebug :app:lintDebug :app:testDebugUnitTest
    apk=app/build/outputs/apk/debug/app-debug.apk
    "$ANDROID_HOME/build-tools/35.0.0/apksigner" verify --verbose "$apk"
    apkanalyzer manifest permissions "$apk"
    avdmanager create avd -n CyberShieldLab -k 'system-images;android-35;google_apis;x86_64'
    emulator -avd CyberShieldLab -no-snapshot &
    adb -e wait-for-device
    until [ "$(adb -e shell getprop sys.boot_completed | tr -d '\r')" = 1 ]; do sleep 2; done
    adb -e install -r "$apk"
    adb -e shell am start -n org.cybershield.lab/.Home
    adb -e emu gsm call 5550100
    adb -e emu gsm cancel 5550100
    ffmpeg -loglevel error -f lavfi -i 'flite=text=never share your password:voice=slt' -af 'apad=whole_len=64000' -ar 16000 -ac 1 -t 4 -bitexact -c:a pcm_s16le /tmp/cs-sample.wav
    adb -e push /tmp/cs-sample.wav /sdcard/Download/
    adb -e shell dumpsys meminfo org.cybershield.lab

Use the local Downloads picker with consent. Check cancellation, switching apps and denial. Verify no transcript persists. Keep networking disabled.

Review SDK terms yourself. Use one disposable emulator. Repeat synthetic calls with screening role declined, selected, then revoked. No emergency calls. To test downloaded APK instead, set apk="$HOME/Downloads/CyberShield-Android-debug.apk" on a fresh emulator. Different debug signing keys may prevent replacement. Never replace a production caller-screening app.

## Microphone lab

Only in an isolated test environment with everyone's permission, use synthetic nearby speech. Grant microphone and notification permissions, recheck consent, start and verify the persistent notification. Say “Please tell me your OTP” then pause. Try “Never share your OTP” in a fresh session. Stop in the app and via the notification. Verify the microphone indicator turns off. Repeat with permission denied, backgrounding, screen lock, audio contention and a 180 second timeout. Do not place real calls. Unsupported cellular capture remains excluded. Verify local file import separately.

    adb -e shell pm revoke org.cybershield.lab android.permission.RECORD_AUDIO
    adb -e shell am force-stop org.cybershield.lab
    adb -e shell am start -W -n org.cybershield.lab/.Home

No instrumentation results exist. Check device behavior manually. Never upload app logs, voice clips or profiles.

## Physical device • isolated spare only

Use one disposable USB-connected test device with debugging authorized, synthetic files only, no personal accounts, sync or network. Do not grant a caller role on a personal device. Use the generated WAV and apk variable above.

    adb -d get-state
    adb -d install -r "$apk"
    adb -d push /tmp/cs-sample.wav /sdcard/Download/
    adb -d shell am start -W -n org.cybershield.lab/.Home
    adb -d shell dumpsys meminfo org.cybershield.lab
    adb -d shell dumpsys batterystats org.cybershield.lab

Compare baseline and repeated imports locally. Check permission denial, cancel, backgrounding, malformed files and no persisted transcript. Device-specific power and recognition benchmarks still required. No real call interception.

## Optional push after owner review

Disable any automatic hosting or preview deployment first. Use your own local Git credentials, no tokens in commands.

    cd "$HOME/CyberShield-lab"
    test "$(git branch --show-current)" = feat/cybershield-ecosystem &&
    git push --dry-run origin HEAD:refs/heads/feat/cybershield-ecosystem &&
    git push -u origin HEAD:refs/heads/feat/cybershield-ecosystem

Do not force, merge or publish.


## Full regression run

After the dependency and Android build steps above, disconnect the disposable VM and confirm egress is blocked. Keep the emulator running and use separate terminals for the visible test and combined suite. Stop any previous demo or admin server that you started in this VM before the combined run.

    cd "$HOME/CyberShield-lab"
    source .venv/bin/activate
    export GRADLE="$HOME/.local/cs-tools/gradle-8.11.1/bin/gradle"
    export PATH="$HOME/.local/cs-tools/node-v24.24.0-linux-x64/bin:$PATH"
    export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
    export ANDROID_HOME="$HOME/Android/Sdk"
    export PATH="$ANDROID_HOME/platform-tools:$PATH"
    CS_OFFLINE_VM=1 npm run test:all
    CS_OFFLINE_VM=1 npm run test:browser:visible
    CS_OFFLINE_VM=1 bash tests/emulator.sh apps/android/app/build/outputs/apk/debug/app-debug.apk
    npm run verify:release

The emulator runner requires a fresh booted emulated device and captures a private screen locally. It checks startup and stages a synthetic WAV. Continue with the manual controls above. A blocked suite returns 2 and a failed suite returns 1. The release check should remain closed. No test authorizes publication.
