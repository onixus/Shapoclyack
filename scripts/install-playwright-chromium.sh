#!/bin/sh
# Playwright's own download client gives up after 30s. cdn.playwright.dev is
# slower than that under QEMU, so a release build dies on a timeout that a
# plain curl on the same host does not. Retry here, not in the Dockerfile:
# Dockerfile RUN turns $$ into a literal that dash rejects.
set -eu

ok=0
attempt=1
while [ "$attempt" -le 5 ]; do
  if PLAYWRIGHT_DOWNLOAD_CONNECTION_TIMEOUT=300000 python -m playwright install chromium; then
    ok=1
    break
  fi
  echo "playwright install chromium failed (attempt ${attempt}/5); retrying" >&2
  sleep $((attempt * 20))
  attempt=$((attempt + 1))
done
test "$ok" = 1
