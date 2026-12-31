package com.security.poc.hybridpki;

import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.HexFormat;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.CertificationRequestInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.SubjectAltPublicKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;

/** Small helpers shared by the package: signers, verifiers, PEM, names. */
final class CryptoSupport {

    /**
     * Used as an instance, never registered with {@code Security.addProvider}, so
     * the SunPKCS11 demos in this app keep their provider order.
     */
    static final Provider BC = new BouncyCastleProvider();

    /** Position of the "signature" (algorithm) field inside a v3 TBSCertificate. */
    private static final int TBS_SIGNATURE_FIELD = 2;

    private CryptoSupport() {
    }

    static ContentSigner signer(PrivateKey key) throws Exception {
        String algorithm = key.getAlgorithm().equals("RSA") ? "SHA256withRSA" : key.getAlgorithm();
        return new JcaContentSignerBuilder(algorithm).setProvider(BC).build(key);
    }

    static ContentVerifierProvider verifier(PublicKey key) throws Exception {
        return new JcaContentVerifierProviderBuilder().setProvider(BC).build(key);
    }

    static PublicKey publicKey(SubjectPublicKeyInfo info) throws IOException {
        return new JcaPEMKeyConverter().setProvider(BC).getPublicKey(info);
    }

    static SubjectPublicKeyInfo info(PublicKey key) {
        return SubjectPublicKeyInfo.getInstance(key.getEncoded());
    }

    /** The ML-DSA key a hybrid certificate carries in its extension, or null. */
    static SubjectPublicKeyInfo alternativeKey(X509CertificateHolder cert) {
        SubjectAltPublicKeyInfo alt = cert.hasExtensions()
                ? SubjectAltPublicKeyInfo.fromExtensions(cert.getExtensions()) : null;
        return alt == null ? null : SubjectPublicKeyInfo.getInstance(alt.toASN1Primitive());
    }

    /** "RSA-2048", "ML-DSA-65", ... */
    static String keyName(PublicKey key) {
        return key instanceof RSAPublicKey rsa ? "RSA-" + rsa.getModulus().bitLength() : key.getAlgorithm();
    }

    static String algorithmName(ASN1ObjectIdentifier oid) {
        return new DefaultAlgorithmNameFinder().getAlgorithmName(oid);
    }

    /**
     * The exact bytes the ML-DSA signature covers (X.509 "PreTBSCertificate"):
     * the certificate body WITHOUT the RSA algorithm field and WITHOUT the
     * altSignatureValue extension, which does not exist yet at that moment.
     */
    static byte[] bytesCoveredByAlternativeSignature(X509CertificateHolder cert) throws IOException {
        ASN1Sequence tbs = ASN1Sequence.getInstance(
                cert.toASN1Structure().getTBSCertificate().toASN1Primitive());
        ASN1EncodableVector fields = new ASN1EncodableVector();
        for (int i = 0; i < tbs.size() - 1; i++) {
            if (i != TBS_SIGNATURE_FIELD) {
                fields.add(tbs.getObjectAt(i));
            }
        }
        ASN1EncodableVector extensions = new ASN1EncodableVector();
        Extensions all = cert.getExtensions();
        for (ASN1ObjectIdentifier oid : all.getExtensionOIDs()) {
            if (!oid.equals(Extension.altSignatureValue)) {
                extensions.add(all.getExtension(oid));
            }
        }
        fields.add(new DERTaggedObject(true, 3, new DERSequence(extensions)));
        return new DERSequence(fields).getEncoded(ASN1Encoding.DER);
    }

    /** Same idea for a CSR: the request body without the altSignatureValue attribute. */
    static byte[] bytesCoveredByAlternativeSignature(PKCS10CertificationRequest csr) throws IOException {
        CertificationRequestInfo info = csr.toASN1Structure().getCertificationRequestInfo();
        ASN1EncodableVector attributes = new ASN1EncodableVector();
        for (Attribute attribute : csr.getAttributes()) {
            if (!attribute.getAttrType().equals(Extension.altSignatureValue)) {
                attributes.add(attribute);
            }
        }
        return new CertificationRequestInfo(info.getSubject(), info.getSubjectPublicKeyInfo(), new DERSet(attributes))
                .getEncoded(ASN1Encoding.DER);
    }

    /** For the tamper demos: changes the last letter of the subject, the DER structure stays readable. */
    static byte[] changeSubject(byte[] der, X500Name name) throws IOException {
        byte[] subject = name.getEncoded();
        for (int i = 0; i <= der.length - subject.length; i++) {
            if (Arrays.equals(der, i, i + subject.length, subject, 0, subject.length)) {
                byte[] changed = der.clone();
                changed[i + subject.length - 1] ^= 1;
                return changed;
            }
        }
        throw new IllegalStateException("Subject not found");
    }

    static String toPem(Object certificateOrCsr) {
        StringWriter text = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(text)) {
            writer.writeObject(certificateOrCsr);
        } catch (IOException e) {
            throw new IllegalStateException("PEM encoding failed", e);
        }
        return text.toString();
    }

    /** @return the parsed object if it is of the wanted type; anything else is a caller error */
    static <T> T fromPem(String pem, Class<T> wanted) {
        Object parsed;
        try (PEMParser parser = new PEMParser(new StringReader(pem == null ? "" : pem))) {
            parsed = parser.readObject();
        } catch (IOException | RuntimeException e) {
            throw new IllegalArgumentException("The PEM text could not be read");
        }
        if (!wanted.isInstance(parsed)) {
            throw new IllegalArgumentException("Expected PEM of type " + wanted.getSimpleName());
        }
        return wanted.cast(parsed);
    }

    static String sha256(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
