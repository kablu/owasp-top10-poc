package com.security.poc.hybridpki;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectAltPublicKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.operator.ContentSigner;

/**
 * One CA (root or sub) of any {@link HierarchyType}.
 *
 * <p>For {@link HierarchyType#HYBRID} it writes two signatures into one certificate
 * (ITU-T X.509 2019 "alternative signature", often called Catalyst):
 * <ol>
 *   <li>ML-DSA signs the body; the result goes in the {@code altSignatureValue} extension.</li>
 *   <li>RSA signs the complete body, including that extension; the result goes in the
 *       normal signature field.</li>
 * </ol>
 * One certificate has one issuer, so a hybrid CA must own BOTH private keys.
 */
final class CertificateAuthority {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final HierarchyType type;
    private final KeyBundle keys;
    private final X509CertificateHolder certificate;

    private CertificateAuthority(HierarchyType type, KeyBundle keys, X509CertificateHolder certificate) {
        this.type = type;
        this.keys = keys;
        this.certificate = certificate;
    }

    HierarchyType type() {
        return type;
    }

    X509CertificateHolder certificate() {
        return certificate;
    }

    /** Package-private: only the attack simulation reads the CA's keys. */
    KeyBundle keys() {
        return keys;
    }

    /** Self-signed root. ML-DSA-87 because a root lives longest. */
    static CertificateAuthority createRoot(HierarchyType type) throws Exception {
        KeyBundle keys = KeyBundle.generate(type, "ML-DSA-87");
        X500Name name = new X500Name("O=PKI Lab,CN=" + type.label() + " Root CA");
        SubjectPublicKeyInfo primary = CryptoSupport.info(keys.primary().getPublic());
        return new CertificateAuthority(type, keys, sign(keys, name, primary, name, primary, alternativeInfo(keys),
                new BasicConstraints(true), Duration.ofDays(3650)));
    }

    /** Sub CA signed by this root. pathLen 0: it can issue users, not more CAs. */
    CertificateAuthority createSubCa() throws Exception {
        KeyBundle subKeys = KeyBundle.generate(type, "ML-DSA-65");
        X500Name name = new X500Name("O=PKI Lab,CN=" + type.label() + " Sub CA");
        return new CertificateAuthority(type, subKeys, sign(keys, certificate.getSubject(),
                certificate.getSubjectPublicKeyInfo(), name, CryptoSupport.info(subKeys.primary().getPublic()),
                alternativeInfo(subKeys), new BasicConstraints(0), Duration.ofDays(1825)));
    }

    /** End-user certificate. {@link RegistrationAuthority} must have approved the request first. */
    X509CertificateHolder issueUser(X500Name subject, SubjectPublicKeyInfo primary, SubjectPublicKeyInfo alternative)
            throws Exception {
        return sign(keys, certificate.getSubject(), certificate.getSubjectPublicKeyInfo(), subject, primary,
                alternative, new BasicConstraints(false), Duration.ofDays(type.userValidityDays()));
    }

    private static SubjectPublicKeyInfo alternativeInfo(KeyBundle keys) {
        return keys.alternative() == null ? null : CryptoSupport.info(keys.alternative().getPublic());
    }

    private static X509CertificateHolder sign(KeyBundle issuerKeys, X500Name issuer, SubjectPublicKeyInfo issuerKey,
            X500Name subject, SubjectPublicKeyInfo primary, SubjectPublicKeyInfo alternative,
            BasicConstraints constraints, Duration validity) throws Exception {
        X509v3CertificateBuilder builder =
                body(issuer, issuerKey, subject, primary, alternative, constraints, validity);
        ContentSigner primarySigner = CryptoSupport.signer(issuerKeys.primary().getPrivate());
        if (issuerKeys.alternative() == null) {
            return builder.build(primarySigner);
        }
        // false = NON-critical extensions: software that does not know them skips them.
        return builder.build(primarySigner, false, CryptoSupport.signer(issuerKeys.alternative().getPrivate()));
    }

    /** Everything except the signatures. */
    static X509v3CertificateBuilder body(X500Name issuer, SubjectPublicKeyInfo issuerKey, X500Name subject,
            SubjectPublicKeyInfo primary, SubjectPublicKeyInfo alternative, BasicConstraints constraints,
            Duration validity) throws Exception {
        Instant from = Instant.now().minus(Duration.ofMinutes(5)); // tolerate small clock differences
        JcaX509ExtensionUtils ids = new JcaX509ExtensionUtils();
        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(issuer, new BigInteger(127, RANDOM),
                Date.from(from), Date.from(from.plus(validity)), subject, primary);
        builder.addExtension(Extension.basicConstraints, true, constraints);
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(constraints.isCA()
                ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature));
        if (!constraints.isCA()) {
            builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(
                    new KeyPurposeId[] {KeyPurposeId.id_kp_clientAuth, KeyPurposeId.id_kp_emailProtection}));
        }
        builder.addExtension(Extension.subjectKeyIdentifier, false, ids.createSubjectKeyIdentifier(primary));
        builder.addExtension(Extension.authorityKeyIdentifier, false, ids.createAuthorityKeyIdentifier(issuerKey));
        if (alternative != null) {
            builder.addExtension(Extension.subjectAltPublicKeyInfo, false, new SubjectAltPublicKeyInfo(alternative));
        }
        return builder;
    }
}
