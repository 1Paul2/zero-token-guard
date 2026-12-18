#!/bin/bash
# Usage: ./run.sh <start|stop>
case "$1" in
  start) systemctl start app ;;
  stop) systemctl stop app ;;
  *) echo "unknown command" >&2; exit 1 ;;
esac
