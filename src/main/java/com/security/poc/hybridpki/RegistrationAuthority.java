package com.security.poc.hybridpki;

import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;

/**
 * Answers the migration question: "a CSR arrived, which certificate do I issue?"
 *
 * <p>The answer is inside the CSR. The CA cannot turn an RSA request into an ML-DSA
 * certificate, because only the user has the private key.
 * <pre>
 *   RSA key only           -> LEGACY_RSA
 *   ML-DSA key only        -> PQC
 *   RSA key + ML-DSA key   -> HYBRID
 *   anything else          -> rejected
 * </pre>
 * Checks run in order and stop at the first failure, so the list shows exactly why.
 */
final class RegistrationAuthority {

    static final int MIN_RSA_BITS = 2048;
    static final Set<String> ALLOWED_ML_DSA = Set.of("ML-DSA-65", "ML-DSA-87");

    /** @param route null when rejected */
    record Decision(HierarchyType route, String reason, List<Check> checks, SubjectPublicKeyInfo alternativeKey) {

        boolean approved() {
            return route != null;
        }
    }

    private RegistrationAuthority() {
    }

    static Decision review(PKCS10CertificationRequest csr) {
        List<Check> checks = new ArrayList<>();

        PublicKey primary;
        try {
            primary = CryptoSupport.publicKey(csr.getSubjectPublicKeyInfo());
        } catch (Exception e) {
            return reject(checks, "Main public key is readable", "Unknown key algorithm "
                    + csr.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm().getId());
        }
        String primaryName = CryptoSupport.keyName(primary);
        checks.add(Check.pass("Main public key is readable", primaryName + ", OID "
                + csr.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm().getId()));

        if (!signatureValid(() -> csr.isSignatureValid(CryptoSupport.verifier(primary)))) {
            return reject(checks, "Main signature is valid",
                    "CSR was changed after signing, or the user does not own the private key");
        }
        checks.add(Check.pass("Main signature is valid", "User owns the " + primaryName + " private key"));

        boolean rsa = primary instanceof RSAPublicKey;
        if (rsa && ((RSAPublicKey) primary).getModulus().bitLength() < MIN_RSA_BITS) {
            return reject(checks, "Main key is allowed and strong enough",
                    primaryName + " is below the minimum of RSA-" + MIN_RSA_BITS);
        }
        if (!rsa && !ALLOWED_ML_DSA.contains(primaryName)) {
            return reject(checks, "Main key is allowed and strong enough", primaryName + " is not in the policy");
        }
        checks.add(Check.pass("Main key is allowed and strong enough", primaryName));

        if (!csr.hasAltPublicKey()) {
            checks.add(Check.pass("Second (alternative) key", "None in this CSR"));
            return rsa
                    ? new Decision(HierarchyType.LEGACY_RSA, "Only an RSA key: legacy Sub CA, short validity so the "
                            + "user comes back soon to migrate", List.copyOf(checks), null)
                    : new Decision(HierarchyType.PQC, "Only an ML-DSA key: PQC Sub CA", List.copyOf(checks), null);
        }
        if (!rsa) {
            return reject(checks, "Second (alternative) key", "Only RSA + ML-DSA is supported as a hybrid pair");
        }

        SubjectPublicKeyInfo altInfo;
        PublicKey alternative;
        try {
            Attribute[] attributes = csr.getAttributes(Extension.subjectAltPublicKeyInfo);
            if (attributes.length != 1 || attributes[0].getAttrValues().size() != 1) {
                return reject(checks, "Second (alternative) key", "Expected exactly one alternative key");
            }
            altInfo = SubjectPublicKeyInfo.getInstance(attributes[0].getAttrValues().getObjectAt(0));
            alternative = CryptoSupport.publicKey(altInfo);
        } catch (Exception e) {
            return reject(checks, "Second (alternative) key", "Alternative key is not readable");
        }
        if (!ALLOWED_ML_DSA.contains(alternative.getAlgorithm())) {
            return reject(checks, "Second (alternative) key",
                    CryptoSupport.keyName(alternative) + " is not in the policy " + ALLOWED_ML_DSA.stream().sorted().toList());
        }
        checks.add(Check.pass("Second (alternative) key", alternative.getAlgorithm() + ", OID "
                + altInfo.getAlgorithm().getAlgorithm().getId()));

        if (!signatureValid(() -> csr.isAltSignatureValid(CryptoSupport.verifier(alternative)))) {
            return reject(checks, "Second (alternative) signature is valid",
                    "User did not prove possession of the " + alternative.getAlgorithm() + " private key");
        }
        checks.add(Check.pass("Second (alternative) signature is valid",
                "User owns the " + alternative.getAlgorithm() + " private key"));
        return new Decision(HierarchyType.HYBRID, "RSA and ML-DSA keys, both proven: hybrid Sub CA",
                List.copyOf(checks), altInfo);
    }

    private interface SignatureCheck {
        boolean run() throws Exception;
    }

    /** Fail closed: an exception while verifying means "not valid". */
    private static boolean signatureValid(SignatureCheck check) {
        try {
            return check.run();
        } catch (Exception e) {
            return false;
        }
    }

    private static Decision reject(List<Check> checks, String rule, String detail) {
        checks.add(Check.fail(rule, detail));
        return new Decision(null, detail, List.copyOf(checks), null);
    }
}
