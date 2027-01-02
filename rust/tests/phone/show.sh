#!/bin/bash
# Puts the end of a step's output on the run's summary page. After a failure also the lines that say what went wrong,
# as an error: that is all that can be read without opening the log.
#   show.sh "title" output.txt success|failure
file=$2
[ -s "$file" ] || exit 0
# An annotation is one line, with these characters escaped.
line() { tr -d '\r' | iconv -f utf-8 -t utf-8 -c | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}'; }
if [ "$3" = failure ]; then
  if grep -q '^FAIL' "$file"; then
    # Our own tests: each failure, and the indented lines under it that explain it.
    first=$(awk '/^FAIL/ {on = 1; print; next} /^ / {if (on) print; next} {on = 0}' "$file" | head -c 5500 | line)
  else
    first=$(grep -aE -A7 'error(\[E[0-9]+\])?:|ERROR:|What went wrong|panicked at|Traceback|undefined symbol' "$file" |
      grep -vE '^\s*$|Picked up' | head -45 | head -c 5000 | line)
  fi
  echo "::error title=$1::${first:-$(tail -n 25 "$file" | tail -c 4000 | line)}"
fi
# Without the long lists of what was downloaded, built or left as it was.
echo "::notice title=$1::$(grep -avE '^ *(Compiling|Downloaded|Downloading|Checking) |^> Task [^ ]*( UP-TO-DATE| NO-SOURCE| FROM-CACHE)?$|^\s*$' "$file" | tail -c 5500 | line)"
