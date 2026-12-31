#!/bin/bash
# Apply every migration recipe to the five open-source projects in both modes. Usage: five_projects.sh BEFORE_DIR AFTER_DIR PYTHON
# BEFORE_DIR holds: paramiko pyjwt jose-js (packages/jwa, packages/jws, packages/jsonwebtoken) jwt-cpp libjwt
B=$1; A=$2; PY=$3; H=$(cd "$(dirname "$0")" && pwd); cd "$H"; mkdir -p "$A"
go() { $PY migrate_tree.py --backend ../../backend --before "$B/$1" --after "$A/$1-$2" --mode "$2" --name "$1-$2" "${@:3}"; }
for m in coexist pqc-only; do
  go paramiko $m --recipe ssh-mlkem768x25519 --recipe ssh-mldsa44-ed25519 --url https://github.com/paramiko/paramiko &
  go pyjwt $m --recipe jose-mldsa --url https://github.com/jpadilla/pyjwt & wait
  go jose-js $m --recipe jose-mldsa-js --url "https://github.com/auth0/node-jwa node-jws node-jsonwebtoken" --commit "fe652576bd4dafcc72042e1f0e022098c713decd 44e90947915a238c5bca6bf66d5d7d36edb656a6 b924272f29192e12926b5414546f7c5bfcc9579d" &
  go jwt-cpp $m --recipe jose-mldsa-cpp --url https://github.com/Thalhammer/jwt-cpp --commit 16134c9731d8417dde6aec652d614ce1ebd1eb83 & wait
  go libjwt $m --recipe jose-mldsa-c --url https://github.com/benmcollins/libjwt --commit v3.4.0
done
