#!/bin/sh
# dmg из готового RustyCH.app: sh scripts/make-dmg.sh <RustyCH.app> <out.dmg> <версия>
# Внутри — только приложение, сжатый образ только для чтения (UDZO). Ярлыка «Программы» нет нарочно:
# RustyCH при запуске сам ставится в ~/Applications, а перетащенный в /Applications остался бы второй копией.
set -eu
APP="$1"; OUT="$2"; VERSION="$3"
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
ditto "$APP" "$STAGE/RustyCH.app"
rm -f "$OUT"
hdiutil create -quiet -volname "RustyCH $VERSION" -srcfolder "$STAGE" -fs HFS+ -format UDZO -ov "$OUT"
hdiutil verify -quiet "$OUT"
