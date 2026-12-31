package com.security.poc.hybridpki;

import java.io.ByteArrayInputStream;
import java.security.Provider;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;

/** Verifies user -> Sub CA -> root the way each {@link ClientType} would, and records every check. */
public final class ChainVerifier {

    /** @param accepted what this client decides, which is not the same as "is safe" */
    public record Result(ClientType client, String clientLabel, boolean accepted, List<Check> checks) {
    }

    private ChainVerifier() {
    }

    static Result verify(ClientType client, X509CertificateHolder user, X509CertificateHolder sub,
            X509CertificateHolder root) {
        List<Check> checks = new ArrayList<>();
        boolean ok = standardPath(client, user, sub, root, checks);
        if (ok && client != ClientType.OLD) {
            ok = quantumSafeLink(client, sub, root, checks);
            ok = quantumSafeLink(client, user, sub, checks) && ok;
        }
        return new Result(client, client.label(), ok, List.copyOf(checks));
    }

    /** RFC 5280 path validation: normal signatures, dates, CA flags, path length, critical extensions. */
    private static boolean standardPath(ClientType client, X509CertificateHolder user, X509CertificateHolder sub,
            X509CertificateHolder root, List<Check> checks) {
        String rule = "Standard X.509 path (main signatures, dates, CA flags)";
        if (client == ClientType.OLD) {
            // Recent JDKs, 21 updates included, already verify ML-DSA, so "old" has to be stated, not assumed.
            for (X509CertificateHolder cert : List.of(root, sub, user)) {
                if (!PKCSObjectIdentifiers.sha256WithRSAEncryption.equals(cert.getSignatureAlgorithm().getAlgorithm())) {
                    checks.add(Check.fail(rule, "Unknown signature algorithm "
                            + cert.getSignatureAlgorithm().getAlgorithm().getId() + " on " + cert.getSubject()));
                    return false;
                }
            }
        }
        try {
            if (client == ClientType.OLD) {
                validate(CertificateFactory.getInstance("X.509"), CertPathValidator.getInstance("PKIX"), user, sub, root);
            } else {
                Provider bc = CryptoSupport.BC;
                validate(CertificateFactory.getInstance("X.509", bc), CertPathValidator.getInstance("PKIX", bc),
                        user, sub, root);
            }
            checks.add(Check.pass(rule, "Valid. Main signature algorithm: "
                    + CryptoSupport.algorithmName(user.getSignatureAlgorithm().getAlgorithm())));
            return true;
        } catch (Exception e) {
            checks.add(Check.fail(rule, e.getClass().getSimpleName() + ": " + e.getMessage()));
            return false;
        }
    }

    private static void validate(CertificateFactory factory, CertPathValidator validator, X509CertificateHolder user,
            X509CertificateHolder sub, X509CertificateHolder root) throws Exception {
        PKIXParameters params = new PKIXParameters(Set.of(new TrustAnchor(parse(factory, root), null)));
        params.setRevocationEnabled(false); // this lab has no CRL/OCSP
        validator.validate(factory.generateCertPath(List.of(parse(factory, user), parse(factory, sub))), params);
    }

    private static X509Certificate parse(CertificateFactory factory, X509CertificateHolder cert) throws Exception {
        return (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(cert.getEncoded()));
    }

    /** One link of the chain: is there an ML-DSA signature from the issuer, and is it valid? */
    private static boolean quantumSafeLink(ClientType client, X509CertificateHolder cert,
            X509CertificateHolder issuer, List<Check> checks) {
        String rule = "ML-DSA signature on: " + cert.getSubject();
        String main = CryptoSupport.algorithmName(cert.getSignatureAlgorithm().getAlgorithm());
        if (RegistrationAuthority.ALLOWED_ML_DSA.contains(main)) {
            checks.add(Check.pass(rule, "The main signature is already " + main));
            return true;
        }
        if (cert.getExtension(Extension.altSignatureValue) == null
                || cert.getExtension(Extension.altSignatureAlgorithm) == null) {
            if (client == ClientType.LAX) {
                // THE BUG: an attacker who broke RSA simply leaves the ML-DSA part out.
                checks.add(Check.pass(rule, "MISSING, but this client treats it as optional and continues"));
                return true;
            }
            checks.add(Check.fail(rule, "Missing. Mandatory for this client, so the certificate is refused"));
            return false;
        }
        try {
            SubjectPublicKeyInfo key = CryptoSupport.alternativeKey(issuer);
            if (key == null) {
                checks.add(Check.fail(rule, "Issuer certificate has no ML-DSA key"));
                return false;
            }
            if (cert.isAlternativeSignatureValid(CryptoSupport.verifier(CryptoSupport.publicKey(key)))) {
                checks.add(Check.pass(rule, "Valid, checked with the issuer's "
                        + CryptoSupport.algorithmName(key.getAlgorithm().getAlgorithm()) + " key"));
                return true;
            }
            checks.add(Check.fail(rule, "Present, but NOT made by the issuer's ML-DSA key"));
        } catch (Exception e) {
            checks.add(Check.fail(rule, "Could not be verified: " + e.getMessage()));
        }
        return false;
    }
}
