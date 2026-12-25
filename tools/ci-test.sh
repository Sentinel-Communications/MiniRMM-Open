#!/usr/bin/env bash
# "go test" for the workflows. GitHub shows a step's log only to people who
# are logged in, but annotations to everybody: what failed is repeated there
# (GitHub takes ten per step, of 4096 characters each).
set -u
log=$(mktemp) || exit 1
trap 'rm -f "$log"' EXIT
go test "$@" 2>&1 | tee "$log"
code=${PIPESTATUS[0]}
if [ "$code" -ne 0 ]; then
	awk '
		# With -v, what a test says comes before its result, otherwise after.
		function done() { if (failed) all = all buf; buf = ""; failed = 0 }
		{ sub(/\r$/, "") }
		/^=== / { verbose = 1; next }
		/^ +--- (PASS|SKIP)/ || /^\{"time"/ || /^time=.* level=/ { next }
		/^--- (PASS|SKIP)/ || /^(ok|\?) / { done(); next }
		/^--- FAIL/ && !verbose { done() }
		{ gsub(/%/, "%25"); buf = buf substr($0, 1, 1000) "\n" }
		/^--- FAIL/ { failed = 1; if (verbose) done() }
		/^FAIL/ { failed = 1; done() }
		END {
			done()
			n = split(all, line, "\n")
			for (i = 1; i <= n && notes < 9; i++) {
				msg = msg line[i] "%0A"
				if (length(msg) > 2800 || i == n) { print "::error title=go test::" msg; msg = ""; notes++ }
			}
		}' "$log"
fi
exit "$code"
