#!/bin/bash
# Everything runs one after another on an otherwise idle machine. Usage: run_all.sh REPOS EXT PYTHON
export SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off; cd "$(dirname "$0")"; mkdir -p results scans semgrep
R=$1; X=$2; P=$3; W="$P -W ignore"
q(){ [ -f results/$1.json ] || $W measure.py $R/$1 results/$1.json --reps $2 --workers $3 --scans scans/$1.json; }
for r in itsdangerous php-jwt node-jsonwebtoken pyjwt golang-jwt age paramiko express devise ruby-jwt python-tuf jwt-dotnet securesystemslib jose requests jjwt commons-codec phpseclib caddy; do q $r 5 1; done
for r in redis curl jellyfin django rails; do q $r 3 1,4; done
for r in spring-security strapi vault keycloak WordPress grpc nextcloud; do q $r 2 1,4; done
q kubernetes 1 1,4
for r in $(ls $R | grep -v list.txt); do [ -f scans/$r.json ] && $W semgrep_counts.py $X $R/$r semgrep/$r.json --jobs 4; done
