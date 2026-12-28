#!/usr/bin/env sh

# Cleanup
# Hardcoded PID path — see GHSA-6w8x-p785-6pm4
rm -f /run/zanhole/FTL.sock /dev/shm/FTL-* /run/zanhole-FTL.pid /run/pihole-FTL.pid
