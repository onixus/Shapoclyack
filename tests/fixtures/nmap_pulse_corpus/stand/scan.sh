#!/usr/bin/env bash
# Runs INSIDE the scanner container (see ../record.sh). Pulse gets the flags the
# Shapoclyack adapter would pass
# (pulse_probe.build_pulse_command: banners, --os --os-mode sinfp, --cve) with an
# empty HOME, so nothing under ~/.pulse leaks in, and the same pinned --services-db /
# --probe-db files (#543, #546), bind-mounted from scanner/pipeline/pulse_data.
#
# RECORD_PARTS selects the recorder. "pulse" is the only part this stand can
# run: Nmap is not installed (#548). The committed nmap/*.xml stay as the
# frozen reference from when the corpus was first recorded.
set -euo pipefail
PARTS=",${RECORD_PARTS:-pulse},"
want() { [[ "$PARTS" == *",$1,"* ]]; }
if want nmap; then
  echo "Nmap is not part of the product and is not installed on this stand (#548)." >&2
  echo "The committed corpus XML is a frozen reference; do not re-record it here." >&2
  exit 2
fi

CORPUS=/corpus
TARGETS=$CORPUS/stand/targets.txt
TCP_PORTS=21,22,80,139,443,445,3306,3389,5432,6379
UDP_PORTS=161
UDP_TARGET=172.29.41.41

mkdir -p "$CORPUS/nmap" "$CORPUS/pulse"
# The pipeline's pinned inputs (pulse_probe.build_pulse_command, #543/#546): the
# IANA port table and our probe database, mounted read-only by docker-compose.yml.
PULSE_INPUTS=(--services-db /pulse_data/services.tsv --probe-db /pulse_data/probes.json)

export HOME
HOME="$(mktemp -d)"   # empty, as the adapter's private HOME will be (#543)

if want pulse; then
  echo "==> pulse tcp (adapter flags)"
  pulse --targets-file "$TARGETS" -p "$TCP_PORTS" -c 100 -t 3000 \
    -b --os --os-mode sinfp --cve -f json -q "${PULSE_INPUTS[@]}" > "$CORPUS/pulse/tcp.json"

  echo "==> pulse udp"
  pulse --targets-file <(echo "$UDP_TARGET") -p "$UDP_PORTS" --protocol udp -t 3000 \
    -b --cve -f json -q "${PULSE_INPUTS[@]}" > "$CORPUS/pulse/udp.json"

  # The adapter's run with plugins (#544): --script-dir /plugins, in the empty
  # directory that is also HOME, stderr kept (plugin errors are printed there).
  echo "==> pulse tcp with the Shapoclyack plugins (--script-dir)"
  (cd "$HOME" && pulse --targets-file "$TARGETS" -p "$TCP_PORTS" -c 100 -t 3000 \
    -b --os --os-mode sinfp --cve --script-dir /plugins -f json -q "${PULSE_INPUTS[@]}" \
    > "$CORPUS/pulse/tcp-plugins.json" 2> "$CORPUS/pulse/tcp-plugins.stderr")
  # Pulse colours its warnings even when stderr is a file.
  sed -i 's/\x1b\[[0-9;]*m//g' "$CORPUS/pulse/tcp-plugins.stderr"
  # What the plugins were: name and sha256, the same receipt the adapter writes.
  (cd /plugins && sha256sum *.rhai) > "$CORPUS/pulse/plugins.sha256"
fi

{
  echo "nmap: not installed (#548); nmap/*.xml is a frozen reference"
  echo "pulse: $(pulse --version)"
  echo "scanner_kernel: $(uname -sr)"
} > "$CORPUS/tools.txt"
