// jsonwebtoken (migrated) as a JOSE peer.  issue ALG KEY | verify ALG KEY TOKENFILE
const fs = require('fs'), jwt = require(process.env.QS_JWT), [op, alg, key, file] = process.argv.slice(2), k = fs.readFileSync(key);
try {
  if (op === 'issue') process.stdout.write(jwt.sign({ sub: 'peer' }, k, { algorithm: alg, noTimestamp: true }));
  else process.stdout.write('VALID ' + jwt.verify(fs.readFileSync(file, 'utf8').trim(), k, { algorithms: [alg] }).sub);
} catch (e) { process.stdout.write('INVALID ' + e.message); }
