#!/bin/sh
# Unpack Chromium zips staged next to the Dockerfile. Do not download here:
# Playwright's client times out inside buildkit, while the host fetches the
# same zips in seconds.
set -eu

arch="${TARGETARCH:?TARGETARCH is required}"
urls=/tmp/playwright-chromium.urls
browsers=$(python -c 'import pathlib, playwright; print(pathlib.Path(playwright.__file__).parent / "driver" / "package" / "browsers.json")')

python - "$arch" "$urls" "$browsers" <<'PY'
import json
import pathlib
import sys
import zipfile

arch, urls_path, browsers_path = sys.argv[1:]
rows = []
for line in pathlib.Path(urls_path).read_text().splitlines():
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    row_arch, _name, url, directory, executable = line.split()
    if row_arch == arch:
        rows.append((url, directory, executable))
if not rows:
    raise SystemExit(f"no Chromium rows for {arch}")

browsers = json.loads(pathlib.Path(browsers_path).read_text())
by_name = {item["name"]: item for item in browsers["browsers"]}
root = pathlib.Path("/opt/playwright")
root.mkdir(parents=True, exist_ok=True)
for url, directory, executable in rows:
    version = url.split("/builds/cft/")[1].split("/")[0]
    browser_name = "chromium-headless-shell" if directory == "chromium_headless_shell" else directory
    item = by_name[browser_name]
    if item.get("browserVersion") != version:
        raise SystemExit(
            f"{browser_name} browsers.json is {item.get('browserVersion')}, urls pin {version}"
        )
    zip_path = pathlib.Path("/tmp/chromium") / pathlib.Path(url).name
    dest = root / f"{directory}-{item['revision']}"
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path) as archive:
        archive.extractall(dest)
    binary = dest / executable
    if not binary.is_file():
        raise SystemExit(f"missing {binary}")
    binary.chmod(0o755)
    (dest / "INSTALLATION_COMPLETE").write_text("")
PY
