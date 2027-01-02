package com.security.poc.webauthn;

import com.upokecenter.cbor.CBORObject;
import com.yubico.webauthn.data.ByteArray;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Decodes a COSE_Key (RFC 9052) from its CBOR (RFC 8949) bytes into readable fields.
 *
 * <p>A WebAuthn public key is a CBOR map with INTEGER labels, e.g. an ES256 passkey:
 * <pre>{1: 2, 3: -7, -1: 1, -2: &lt;x&gt;, -3: &lt;y&gt;}</pre>
 * label 1 = kty (key type), 3 = alg, -1 = crv, -2/-3 = the EC X/Y coordinates.
 * This turns those numbers into names like "EC2 / ES256 / P-256" for the UI.
 */
final class CoseKey {

    private CoseKey() {}

    static Map<String, Object> decode(ByteArray coseKey) {
        Map<String, Object> out = new LinkedHashMap<>();
        try {
            CBORObject key = CBORObject.DecodeFromBytes(coseKey.getBytes());
            int kty = key.get(CBORObject.FromObject(1)).AsInt32();      // label 1: kty
            out.put("kty", kty);
            out.put("ktyName", ktyName(kty));

            CBORObject algObj = key.get(CBORObject.FromObject(3));      // label 3: alg
            if (algObj != null) {
                int alg = algObj.AsInt32();
                out.put("alg", alg);
                out.put("algName", algName(alg));
            }
            if (kty == 2) {                                            // EC2: label -1 = crv
                CBORObject crvObj = key.get(CBORObject.FromObject(-1));
                if (crvObj != null) {
                    int crv = crvObj.AsInt32();
                    out.put("crv", crv);
                    out.put("crvName", crvName(crv));
                }
                out.put("coordinateBytes", coordinateLength(key));
            } else if (kty == 3) {                                     // RSA: label -1 = modulus n
                CBORObject n = key.get(CBORObject.FromObject(-1));
                if (n != null) {
                    out.put("modulusBits", n.GetByteString().length * 8);
                }
            }
        } catch (Exception e) {
            out.put("error", "could not decode COSE key: " + e.getMessage());
        }
        return out;
    }

    private static Integer coordinateLength(CBORObject key) {
        CBORObject x = key.get(CBORObject.FromObject(-2));
        return x != null ? x.GetByteString().length : null;
    }

    private static String ktyName(int kty) {
        return switch (kty) {
            case 1 -> "OKP (Octet Key Pair, e.g. Ed25519)";
            case 2 -> "EC2 (elliptic curve)";
            case 3 -> "RSA";
            default -> "unknown (" + kty + ")";
        };
    }

    // RFC 9053 algorithm identifiers (all negative).
    private static String algName(int alg) {
        return switch (alg) {
            case -7 -> "ES256 (ECDSA P-256 + SHA-256)";
            case -35 -> "ES384 (ECDSA P-384 + SHA-384)";
            case -36 -> "ES512 (ECDSA P-521 + SHA-512)";
            case -8 -> "EdDSA (Ed25519)";
            case -257 -> "RS256 (RSASSA-PKCS1-v1_5 + SHA-256)";
            case -258 -> "RS384";
            case -259 -> "RS512";
            case -37 -> "PS256 (RSASSA-PSS + SHA-256)";
            default -> "alg " + alg;
        };
    }

    private static String crvName(int crv) {
        return switch (crv) {
            case 1 -> "P-256 (secp256r1)";
            case 2 -> "P-384";
            case 3 -> "P-521";
            case 6 -> "Ed25519";
            default -> "curve " + crv;
        };
    }
}
