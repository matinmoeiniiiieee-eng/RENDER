#!/bin/sh
export REN_PORT=8001
export HU_PORT=8002
PORT=8001 python deplexo_main.py &
REN_PID=$!
if [ -n "$REN_HU_UUID" ]; then
  cat > /tmp/xray-hu.json <<EOF
{"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":8002,"protocol":"vless","settings":{"clients":[{"id":"$REN_HU_UUID"}],"decryption":"none"},"streamSettings":{"network":"httpupgrade","httpupgradeSettings":{"path":"/hu","host":""}}}],"outbounds":[{"protocol":"freedom"}]}
EOF
  ( while true; do xray run -c /tmp/xray-hu.json; echo "xray exited, restarting in 5s" >&2; sleep 5; done ) &
else
  echo "REN_HU_UUID not set: HTTPUpgrade disabled" >&2
fi
python front.py &
wait $REN_PID
