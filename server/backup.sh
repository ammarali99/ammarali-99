#!/bin/sh
# One copy of the database each night, the newest 14 stay. `sh /backup.sh now` makes one at once.
umask 077
make() {
  file="/backups/server-$(date -u +%Y-%m-%d-%H%M).dump"
  # First under another name, so that half a copy never looks like a whole one.
  if pg_dump --format=custom --file="$file.part" && mv "$file.part" "$file"; then
    echo "saved $file"
    ls -1 /backups/server-*.dump | sort -r | tail -n +15 | while read -r old; do rm -- "$old"; done
  else
    rm -f -- "$file.part"
    echo "THE BACKUP DIDN'T WORK"
    return 1
  fi
}
[ "$1" = now ] && { make; exit; }
while true; do
  now=$(date -u +%s)
  sleep $(( (7200 - now % 86400 + 86400) % 86400 + 1 ))
  make
done
