#!/usr/bin/env bash
# Renders the AppMark image set (the app icon as the app shows it on its own screens, light and
# dark) from iOS/NearSigner/AppIcon.icon, which Icon Composer edits and Xcode builds the app icon
# from. Run it after changing the icon. macOS with Xcode 26 or newer.
set -euo pipefail
cd "$(dirname "$0")/.."

icon=iOS/NearSigner/AppIcon.icon
mark=iOS/NearSigner/Assets.xcassets/AppMark.imageset
ictool="$(xcode-select -p)/../Applications/Icon Composer.app/Contents/Executables/ictool"

render() {
    "$ictool" "$icon" --export-image --output-file "$mark/$2" \
        --platform iOS --rendition "$1" --width 512 --height 512 --scale 1 > /dev/null
}
render Default AppMark.png
render Dark AppMark-Dark.png
