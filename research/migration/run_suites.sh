#!/bin/bash
# Run each project's own, unsplit test suite on the original and migrated trees. Usage: run_suites.sh MIGRATE_DIR OUT_DIR
M=$1; O=$2; mkdir -p "$O"
pm(){ (cd "$M/$1" && timeout 280 "$M/$2/bin/python" -m pytest -q -p no:cacheprovider --junitxml="$O/$3.xml" "${@:4}" >"$O/$3.log" 2>&1); }
pm paramiko-before venv-para paramiko-before & pm paramiko-after venv-para2 paramiko-after & wait
for side in before after; do j=venv-jwt; [ $side = after ] && j=venv-jwt2
 pm pyjwt-$side $j pyjwt-$side tests
 pm simplejwt-before $j simplejwt-$side tests      # Simple JWT is unmodified; only the PyJWT underneath it changes
done
