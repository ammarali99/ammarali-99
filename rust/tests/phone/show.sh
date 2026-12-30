#!/bin/bash
# Puts the end of a step's output on the run's summary page. After a failure also the lines that say what went wrong,
# as an error: that is all that can be read without opening the log.
#   show.sh "title" output.txt success|failure
file=$2
[ -s "$file" ] || exit 0
# An annotation is one line, with these characters escaped.
line() { tr -d '\r' | iconv -f utf-8 -t utf-8 -c | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}'; }
if [ "$3" = failure ]; then
  first=$(grep -aE -A7 'error(\[E[0-9]+\])?:|ERROR:|What went wrong|panicked at|^FAIL|Traceback|FATAL EXCEPTION|undefined symbol' "$file" |
    grep -vE '^\s*$|Picked up' | head -45 | head -c 5000 | line)
  echo "::error title=$1::${first:-$(tail -n 25 "$file" | tail -c 4000 | line)}"
fi
echo "::notice title=$1::$(tail -c 5500 "$file" | line)"
