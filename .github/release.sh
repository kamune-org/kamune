#!/usr/bin/env bash
# Run from the checkout root on a fresh release runner.
set -euo pipefail

version='[0-9]+\.[0-9]+\.[0-9]+'
suffix='[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*'
if ! [[ $GITHUB_REF_NAME =~ ^v$version(-$suffix)?$ ]]; then
  echo "Expected a tag such as v1.2.3 or v1.2.3-rc.1" >&2
  exit 1
fi

component_version() {
  local value
  value=$(cat "cmd/$1/VERSION")
  if ! [[ $value =~ ^$version$ ]]; then
    echo "Invalid cmd/$1/VERSION" >&2
    return 1
  fi
  printf '%s' "$value"
}

bus=$(component_version bus)
relay=$(component_version relay)
daemon=$(component_version daemon)
tui=${GITHUB_REF_NAME#v}
echo "Kamune $GITHUB_REF_NAME: Bus $bus, relay $relay, daemon $daemon, TUI $tui"

# Wails packages the checked-in resource files as-is. An archive name
# alone does not set the version displayed by macOS or Windows.
python3 - "$bus" <<'PY'
import json
import plistlib
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

version = sys.argv[1]
build = Path("cmd/bus/build")
with (build / "darwin/Info.plist").open("rb") as f:
    plist = plistlib.load(f, fmt=plistlib.FMT_XML)
win = build / "windows"
info = json.loads((win / "info.json").read_text())
strings = info["info"]["0000"]
manifest = ET.parse(win / "wails.exe.manifest").find("{*}assemblyIdentity")
if any("{{" in value for value in [*strings.values(), manifest.attrib["name"]]):
    sys.exit("Unexpanded Bus Windows resource template")
for key in ("CFBundleVersion", "CFBundleShortVersionString"):
    if plist[key] != version:
        sys.exit(f"Bus {key} disagrees with cmd/bus/VERSION")
if (strings["ProductVersion"] != version or strings["FileVersion"] != version
        or info["fixed"]["file_version"] != version + ".0"
        or info["fixed"]["product_version"] != version + ".0"
        or manifest.get("version") != version + ".0"):
    sys.exit("Bus Windows version disagrees with cmd/bus/VERSION")
PY

if [[ $1 == versions ]]; then
  exit 0
fi

target=${2:?Expected a release target}
case $target in
  darwin|linux) ext="" ;;
  windows) ext=.exe ;;
  *) echo "Unknown target: $target" >&2; exit 1 ;;
esac

out="$PWD/dist/release"
platforms="$target/amd64 $target/arm64"

# The relay and daemon scripts already bundle documentation and config.
build_cli() {
  export CGO_ENABLED=0
  (cd cmd/relay && RELAY_PLATFORMS="$platforms" RELAY_DIST_DIR="$out" \
    bash scripts/build.sh)
  (cd cmd/daemon && DAEMON_PLATFORMS="$platforms" DAEMON_DIST_DIR="$out" \
    bash scripts/build.sh)
  for arch in amd64 arm64; do
    name="tui-v$tui-$target-$arch"
    (cd cmd/tui && GOOS="$target" GOARCH="$arch" go build \
      -trimpath -ldflags="-s -w" -o "$out/$name$ext" .)
    zip -jq "$out/$name.zip" "$out/$name$ext" cmd/tui/README.md LICENSE
  done
}

build_bus() (
  cd cmd/bus
  mkdir -p frontend/dist build/bin
  touch frontend/dist/index.html
  npm ci --prefix frontend
  wails3 generate bindings -clean=true -time-type=Date -f=-tags=production
  npm run build --prefix frontend
  test -s frontend/dist/index.html
  wails3 task common:generate:icons

  for arch in amd64 arm64; do
    name="bus-v$bus-$target-$arch"
    flags=(-tags production -trimpath -buildvcs=false)
    case $target in
      darwin)
        export MACOSX_DEPLOYMENT_TARGET=12.0
        CGO_ENABLED=1 GOARCH="$arch" go build "${flags[@]}" \
          -ldflags="-s -w" -o build/bin/bus .
        wails3 task darwin:create:app:bundle
        (cd build/bin && zip -qr "$out/$name.zip" bus.app)
        ;;
      windows)
        wails3 task windows:generate:syso ARCH="$arch"
        CGO_ENABLED=0 GOOS=windows GOARCH="$arch" go build "${flags[@]}" \
          -ldflags="-s -w -H windowsgui" -o "$out/$name.exe" .
        zip -jq "$out/$name.zip" "$out/$name.exe"
        ;;
      linux)
        # The desktop release uses native GTK and WebKitGTK on amd64.
        if [[ $arch == arm64 ]]; then continue; fi
        CGO_ENABLED=1 go build "${flags[@]}" -ldflags="-s -w" -o "$out/$name" .
        zip -jq "$out/$name.zip" "$out/$name"
        ;;
    esac
    zip -jq "$out/$name.zip" README.md ../../LICENSE
  done
)

# A successful script exit alone does not guarantee every target was built.
check_archive() (
  local name="$1-v$2-$target-$3" member
  local archive="$out/$name.zip"
  member="$name$ext"
  if [[ $1 == bus && $target == darwin ]]; then
    member=bus.app/Contents/MacOS/bus
    unzip -tq "$archive" bus.app/Contents/Info.plist
  fi
  if [[ $1 == relay ]]; then
    unzip -tq "$archive" config.toml
  fi
  unzip -tq "$archive" README.md LICENSE
  local tmp
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  unzip -p "$archive" "$member" > "$tmp"
  local info
  info=$(go version -m "$tmp")
  if ! grep -Fxq $'\tpath\t'"github.com/kamune-org/kamune/cmd/$1" <<< "$info" ||
     ! grep -Fxq $'\tbuild\t'"GOOS=$target" <<< "$info" ||
     ! grep -Fxq $'\tbuild\t'"GOARCH=$3" <<< "$info"; then
    echo "Wrong application or platform in $archive" >&2
    exit 1
  fi
)

case $1 in
  build)
    mkdir -p dist
    mkdir "$out"
    (build_cli)
    build_bus
    ;;
  check) ;;
  *) echo "Expected versions, build or check" >&2; exit 1 ;;
esac

for arch in amd64 arm64; do
  check_archive relay "$relay" "$arch"
  check_archive daemon "$daemon" "$arch"
  check_archive tui "$tui" "$arch"
  if [[ $target != linux || $arch != arm64 ]]; then
    check_archive bus "$bus" "$arch"
  fi
done
