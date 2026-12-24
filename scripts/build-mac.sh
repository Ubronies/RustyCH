#!/bin/sh
# Сборка RustyCH для macOS: dist/RustyCH.app и dist/RustyCH-macos.zip (файл для релиза на GitHub).
#
#   sh scripts/build-mac.sh            — универсальная сборка (Intel + Apple Silicon)
#   sh scripts/build-mac.sh --native   — только под этот Mac (быстрее, для проверок)
#   sh scripts/build-mac.sh --from DIR — из готовых DIR/<цель>/RustyCH: в CI их собирают две машины сразу
#
# Подпись: самоподписанный сертификат «RustyCH Self-Signed» из связки ключей, если он есть, иначе ad-hoc.
# Доверия Gatekeeper ни то ни другое не даёт (нужен платный Developer ID), но постоянный сертификат
# убирает «Добавлены фоновые объекты» и повторный вопрос Keychain после каждого обновления — так же в Clod Helper.
set -eu
cd "$(dirname "$0")/.."

VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
APP=dist/RustyCH.app
IDENTITY="RustyCH Self-Signed"

if [ "${1:-}" = "--native" ]; then
    cargo build --release
    BIN=target/release/RustyCH
else
    if [ "${1:-}" = "--from" ]; then
        INTEL="$2/x86_64-apple-darwin/RustyCH"; ARM="$2/aarch64-apple-darwin/RustyCH"
    else
        rustup target add x86_64-apple-darwin aarch64-apple-darwin >/dev/null
        cargo build --release --target x86_64-apple-darwin
        cargo build --release --target aarch64-apple-darwin
        INTEL=target/x86_64-apple-darwin/release/RustyCH; ARM=target/aarch64-apple-darwin/release/RustyCH
    fi
    mkdir -p target/universal
    lipo -create -output target/universal/RustyCH "$INTEL" "$ARM"
    chmod +x target/universal/RustyCH # через артефакты CI права не доходят
    BIN=target/universal/RustyCH
fi

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/RustyCH"

# иконка .icns из logo-source.png (1024 px). У Apple подложка занимает 824 точки из 1024, остальное — поля:
# без них иконка в Dock и Finder крупнее соседних
ICONSET=$(mktemp -d)/RustyCH.iconset
mkdir -p "$ICONSET"
LOGO="$ICONSET/../logo.png"
sips -Z 832 ui/assets/logo-source.png --out "$LOGO" >/dev/null
sips -p 1024 1024 "$LOGO" >/dev/null
for s in 16 32 128 256 512; do
    sips -z $s $s "$LOGO" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
    d=$((s * 2))
    sips -z $d $d "$LOGO" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/RustyCH.icns"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>ru</string>
	<key>CFBundleName</key>
	<string>RustyCH</string>
	<key>CFBundleDisplayName</key>
	<string>RustyCH</string>
	<key>CFBundleIdentifier</key>
	<string>by.rusty.rustych</string>
	<key>CFBundleExecutable</key>
	<string>RustyCH</string>
	<key>CFBundleIconFile</key>
	<string>RustyCH</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$VERSION</string>
	<key>CFBundleVersion</key>
	<string>$VERSION</string>
	<key>LSMinimumSystemVersion</key>
	<string>11.0</string>
	<key>LSApplicationCategoryType</key>
	<string>public.app-category.utilities</string>
	<key>LSUIElement</key>
	<true/>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>NSHumanReadableCopyright</key>
	<string>MIT, Ubronies</string>
</dict>
</plist>
PLIST

if security find-identity -v -p codesigning 2>/dev/null | grep -q "$IDENTITY"; then
    codesign --force --deep --options runtime --sign "$IDENTITY" "$APP"
    echo "подпись: $IDENTITY"
else
    codesign --force --deep --sign - "$APP"
    echo "подпись: ad-hoc (нет сертификата «${IDENTITY}»)"
fi
codesign --verify --deep --strict "$APP"

rm -f dist/RustyCH-macos.zip
ditto -c -k --keepParent "$APP" dist/RustyCH-macos.zip
# dmg — для скачивания руками (открыть и запустить RustyCH.app). Автообновление берёт zip
sh scripts/make-dmg.sh "$APP" dist/RustyCH-macos.dmg "$VERSION"
echo "готово: $APP, dist/RustyCH-macos.zip, dist/RustyCH-macos.dmg (v$VERSION)"
shasum -a 256 dist/RustyCH-macos.zip dist/RustyCH-macos.dmg
