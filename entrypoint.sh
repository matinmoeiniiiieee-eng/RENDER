#!/bin/sh
python deplexo_main.py &
REN_PID=$!
if [ -n "$TUNNEL_TOKEN" ]; then
  (
    while true; do
      cloudflared tunnel --no-autoupdate run --token "$TUNNEL_TOKEN"
      echo "cloudflared exited, restarting in 5s" >&2
      sleep 5
    done
  ) &
else
  echo "TUNNEL_TOKEN not set: direct only, no tunnel" >&2
fi
wait $REN_PID
