// Peer over Bouncy Castle's lightweight API.  Requests are tab separated: op alg key=value ...
import java.io.*; import java.security.SecureRandom; import java.util.*;
import org.bouncycastle.crypto.params.*; import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.kems.*; import org.bouncycastle.util.encoders.Hex;
public class Peer {
  static final SecureRandom R = new SecureRandom();
  static MLKEMParameters kem(String a) { return switch (a) { case "ML-KEM-512" -> MLKEMParameters.ml_kem_512; case "ML-KEM-768" -> MLKEMParameters.ml_kem_768; default -> MLKEMParameters.ml_kem_1024; }; }
  static MLDSAParameters dsa(String a) { return switch (a) { case "ML-DSA-44" -> MLDSAParameters.ml_dsa_44; case "ML-DSA-65" -> MLDSAParameters.ml_dsa_65; default -> MLDSAParameters.ml_dsa_87; }; }
  static String run(String op, String a, Map<String, byte[]> r) throws Exception {
    if (a.startsWith("ML-KEM")) switch (op) {
      case "pub": return "pub=" + Hex.toHexString(new MLKEMPrivateKeyParameters(kem(a), r.get("seed")).getPublicKey());
      case "enc": { var e = new MLKEMGenerator(R).generateEncapsulated(new MLKEMPublicKeyParameters(kem(a), r.get("pub"))); return "ss=" + Hex.toHexString(e.getSecret()) + "\tct=" + Hex.toHexString(e.getEncapsulation()); }
      default: return "ss=" + Hex.toHexString(new MLKEMExtractor(new MLKEMPrivateKeyParameters(kem(a), r.get("seed"))).extractSecret(r.get("ct")));
    }
    if (op.equals("pub")) return "pub=" + Hex.toHexString(new MLDSAPrivateKeyParameters(dsa(a), r.get("seed")).getPublicKey());
    MLDSASigner s = new MLDSASigner(); boolean sign = op.equals("sign");
    s.init(sign, sign ? new MLDSAPrivateKeyParameters(dsa(a), r.get("seed")) : new MLDSAPublicKeyParameters(dsa(a), r.get("pub")));
    byte[] m = r.get("msg"); s.update(m, 0, m.length);
    return sign ? "sig=" + Hex.toHexString(s.generateSignature()) : "ok=" + s.verifySignature(r.get("sig"));
  }
  public static void main(String[] x) throws Exception {
    var in = new BufferedReader(new InputStreamReader(System.in)); String l;
    while ((l = in.readLine()) != null) { String[] p = l.split("\t"); Map<String, byte[]> r = new HashMap<>();
      for (int i = 2; i < p.length; i++) { int e = p[i].indexOf('='); r.put(p[i].substring(0, e), Hex.decode(p[i].substring(e + 1))); }
      String o; try { o = run(p[0], p[1], r); } catch (Exception e) { o = "error=" + e; } System.out.println(o); System.out.flush(); } } }
