// Peer over @noble/post-quantum, a pure JavaScript implementation.
import { createInterface } from "node:readline";
import { ml_kem512, ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
const A = { "ML-KEM-512": ml_kem512, "ML-KEM-768": ml_kem768, "ML-KEM-1024": ml_kem1024, "ML-DSA-44": ml_dsa44, "ML-DSA-65": ml_dsa65, "ML-DSA-87": ml_dsa87 };
const h = s => Uint8Array.from(Buffer.from(s, "hex")), x = b => Buffer.from(b).toString("hex");
const run = r => { const a = A[r.alg]; switch (r.op) {
  case "pub": return { pub: x(a.keygen(h(r.seed)).publicKey) };
  case "enc": { const e = a.encapsulate(h(r.pub)); return { ss: x(e.sharedSecret), ct: x(e.cipherText) }; }
  case "dec": return { ss: x(a.decapsulate(h(r.ct), a.keygen(h(r.seed)).secretKey)) };
  case "sign": return { sig: x(a.sign(h(r.msg), a.keygen(h(r.seed)).secretKey)) };
  case "ver": return { ok: String(a.verify(h(r.sig), h(r.msg), h(r.pub))) }; } };
for await (const line of createInterface({ input: process.stdin })) { let o; try { o = run(JSON.parse(line)); } catch (e) { o = { error: String(e.message) }; } console.log(JSON.stringify(o)); }
