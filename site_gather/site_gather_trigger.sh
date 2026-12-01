#!/usr/bin/env bash
# Trigger a gather for a specific BigFix site using its Gather URL.
# Example of sending curl command to /data/trigger-gather-db-with-site 

set -euo pipefail

username="operator_name"
password="operator_password"
server="https://bes-root.local:52311"
# The Gather URL of the site we wish to gather now
GatherURL="http://sync.bigfix.com/cgi-bin/bfgather/bessupport"

# Length of the Gather URL in characters.
LEN=${#GatherURL}
# save a SessionToken to environment
TOKEN=$(curl -k -s -u $username:$password -i $server/api/login | grep -i '^SessionToken:' | awk '{print $2}' | tr -d '\r')
{
  # Encode the length of the Gather URL as a 4-byte little-endian integer.
  # print the four-byte integer length + the ASCII bytes of the Gather URL
  printf "\\x$(printf '%02x' $((LEN & 0xff)))"
  printf "\\x$(printf '%02x' $(((LEN >> 8) & 0xff)))"
  printf "\\x$(printf '%02x' $(((LEN >> 16) & 0xff)))"
  printf "\\x$(printf '%02x' $(((LEN >> 24) & 0xff)))"
  printf '%s' "$GatherURL"
} | curl -k -X POST $server/data/trigger-gather-db-with-site \
  -H "Content-Type: application/octet-stream" \
  --data-binary @- \
  -H "SessionToken: $TOKEN"