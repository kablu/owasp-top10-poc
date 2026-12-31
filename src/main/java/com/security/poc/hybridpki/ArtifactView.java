package com.security.poc.hybridpki;

import java.io.IOException;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.util.ASN1Dump;
import org.bouncycastle.asn1.x509.AltSignatureAlgorithm;
import org.bouncycastle.asn1.x509.AltSignatureValue;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;

/**
 * Everything there is to see inside a certificate or CSR, decoded for humans, plus
 * the PEM and the raw ASN.1 tree so nothing is hidden. Never contains a private key.
 */
public record ArtifactView(String kind, String subject, String issuer, String serialNumber, String notBefore,
        String notAfter, int sizeBytes, List<KeyView> publicKeys, List<SignatureView> signatures,
        List<ExtensionView> extensions, String pem, String asn1) {

    public record KeyView(String role, String storedIn, String algorithm, String oid, int sizeBytes, String sha256,
            String hex) {
    }

    /** @param signedBytes how many bytes the signature covers */
    public record SignatureView(String role, String storedIn, String algorithm, String oid, int sizeBytes, String covers,
            int signedBytes, String signedSha256, String hex) {
    }

    public record ExtensionView(String name, String oid, boolean critical, int sizeBytes, String value, String meaning) {
    }

    private record Description(String name, String meaning) {
    }

    private static final Map<ASN1ObjectIdentifier, Description> KNOWN = Map.of(
            Extension.basicConstraints, new Description("basicConstraints", "Is this a CA, and how many CAs may follow"),
            Extension.keyUsage, new Description("keyUsage", "What the key may be used for"),
            Extension.extendedKeyUsage, new Description("extendedKeyUsage", "Purposes the certificate is good for"),
            Extension.subjectKeyIdentifier, new Description("subjectKeyIdentifier", "Fingerprint of this main key"),
            Extension.authorityKeyIdentifier,
            new Description("authorityKeyIdentifier", "Fingerprint of the issuer's main key, links the chain"),
            Extension.subjectAltPublicKeyInfo,
            new Description("subjectAltPublicKeyInfo", "HYBRID: the owner's second public key (ML-DSA)"),
            Extension.altSignatureAlgorithm,
            new Description("altSignatureAlgorithm", "HYBRID: algorithm of the issuer's second signature"),
            Extension.altSignatureValue,
            new Description("altSignatureValue", "HYBRID: the issuer's second signature (ML-DSA)"));

    static ArtifactView of(X509CertificateHolder cert) throws IOException {
        List<KeyView> keys = new ArrayList<>();
        keys.add(key("Main", "subjectPublicKeyInfo", cert.getSubjectPublicKeyInfo()));
        SubjectPublicKeyInfo alternative = CryptoSupport.alternativeKey(cert);
        if (alternative != null) {
            keys.add(key("Second", "extension subjectAltPublicKeyInfo", alternative));
        }

        List<SignatureView> signatures = new ArrayList<>();
        byte[] body = cert.toASN1Structure().getTBSCertificate().getEncoded();
        signatures.add(signature("Main", "signatureValue", cert.getSignatureAlgorithm().getAlgorithm(),
                cert.getSignature(), "The whole certificate body, including the second signature if there is one", body));
        Extension altValue = cert.getExtension(Extension.altSignatureValue);
        Extension altAlgorithm = cert.getExtension(Extension.altSignatureAlgorithm);
        if (altValue != null && altAlgorithm != null) {
            signatures.add(signature("Second", "extension altSignatureValue",
                    AltSignatureAlgorithm.getInstance(altAlgorithm.getParsedValue()).getAlgorithm().getAlgorithm(),
                    AltSignatureValue.getInstance(altValue.getParsedValue()).getSignature().getOctets(),
                    "The body without the main signature algorithm field and without altSignatureValue itself",
                    CryptoSupport.bytesCoveredByAlternativeSignature(cert)));
        }

        List<ExtensionView> extensions = new ArrayList<>();
        for (Object oid : cert.getExtensionOIDs()) {
            extensions.add(extension(cert.getExtension((ASN1ObjectIdentifier) oid)));
        }
        return new ArtifactView("Certificate", cert.getSubject().toString(), cert.getIssuer().toString(),
                cert.getSerialNumber().toString(16), cert.getNotBefore().toInstant().toString(),
                cert.getNotAfter().toInstant().toString(), cert.getEncoded().length, keys, signatures, extensions,
                CryptoSupport.toPem(cert), ASN1Dump.dumpAsString(cert.toASN1Structure(), true));
    }

    static ArtifactView of(PKCS10CertificationRequest csr) throws IOException {
        List<KeyView> keys = new ArrayList<>();
        keys.add(key("Main", "subjectPKInfo", csr.getSubjectPublicKeyInfo()));
        List<SignatureView> signatures = new ArrayList<>();
        signatures.add(signature("Main", "signature", csr.getSignatureAlgorithm().getAlgorithm(), csr.getSignature(),
                "The whole request body, including the second key and signature if present",
                csr.toASN1Structure().getCertificationRequestInfo().getEncoded()));

        Attribute[] altAlgorithm = csr.getAttributes(Extension.altSignatureAlgorithm);
        Attribute[] altValue = csr.getAttributes(Extension.altSignatureValue);
        if (altAlgorithm.length == 1 && altValue.length == 1) {
            signatures.add(signature("Second", "attribute altSignatureValue",
                    AltSignatureAlgorithm.getInstance(altAlgorithm[0].getAttrValues().getObjectAt(0)).getAlgorithm()
                            .getAlgorithm(),
                    AltSignatureValue.getInstance(altValue[0].getAttrValues().getObjectAt(0)).getSignature().getOctets(),
                    "The request body without the altSignatureValue attribute itself",
                    CryptoSupport.bytesCoveredByAlternativeSignature(csr)));
        }

        List<ExtensionView> attributes = new ArrayList<>();
        for (Attribute attribute : csr.getAttributes()) {
            ASN1ObjectIdentifier oid = attribute.getAttrType();
            Description known = KNOWN.getOrDefault(oid, new Description("attribute", "Not decoded by this lab"));
            int size = attribute.getAttrValues().getEncoded().length;
            attributes.add(new ExtensionView(known.name(), oid.getId(), false, size, size + " bytes (CSR attribute)",
                    known.meaning()));
            if (oid.equals(Extension.subjectAltPublicKeyInfo) && attribute.getAttrValues().size() == 1) {
                keys.add(key("Second", "attribute subjectAltPublicKeyInfo",
                        SubjectPublicKeyInfo.getInstance(attribute.getAttrValues().getObjectAt(0))));
            }
        }
        return new ArtifactView("CSR", csr.getSubject().toString(), null, null, null, null, csr.getEncoded().length,
                keys, signatures, attributes, CryptoSupport.toPem(csr),
                ASN1Dump.dumpAsString(csr.toASN1Structure(), true));
    }

    private static KeyView key(String role, String storedIn, SubjectPublicKeyInfo info) throws IOException {
        byte[] encoded = info.getEncoded();
        String oid = info.getAlgorithm().getAlgorithm().getId();
        String name;
        try {
            PublicKey key = CryptoSupport.publicKey(info);
            name = CryptoSupport.keyName(key);
        } catch (IOException | RuntimeException e) {
            name = "Unknown (" + oid + ")";
        }
        return new KeyView(role, storedIn, name, oid, encoded.length, CryptoSupport.sha256(encoded), hex(encoded));
    }

    private static SignatureView signature(String role, String storedIn, ASN1ObjectIdentifier oid, byte[] value,
            String covers, byte[] signed) {
        return new SignatureView(role, storedIn, CryptoSupport.algorithmName(oid), oid.getId(), value.length, covers,
                signed.length, CryptoSupport.sha256(signed), hex(value));
    }

    private static ExtensionView extension(Extension extension) {
        ASN1ObjectIdentifier oid = extension.getExtnId();
        Description known = KNOWN.getOrDefault(oid, new Description("extension", "Not decoded by this lab"));
        int size = extension.getExtnValue().getOctets().length;
        String value;
        try {
            value = describe(oid, extension, size);
        } catch (RuntimeException e) {
            value = "Not readable";
        }
        return new ExtensionView(known.name(), oid.getId(), extension.isCritical(), size, value, known.meaning());
    }

    private static String describe(ASN1ObjectIdentifier oid, Extension extension, int size) {
        if (oid.equals(Extension.basicConstraints)) {
            BasicConstraints value = BasicConstraints.getInstance(extension.getParsedValue());
            return "CA=" + value.isCA()
                    + (value.getPathLenConstraint() == null ? "" : ", pathLen=" + value.getPathLenConstraint());
        }
        if (oid.equals(Extension.keyUsage)) {
            KeyUsage usage = KeyUsage.getInstance(extension.getParsedValue());
            List<String> names = new ArrayList<>();
            if (usage.hasUsages(KeyUsage.digitalSignature)) {
                names.add("digitalSignature");
            }
            if (usage.hasUsages(KeyUsage.keyCertSign)) {
                names.add("keyCertSign");
            }
            if (usage.hasUsages(KeyUsage.cRLSign)) {
                names.add("cRLSign");
            }
            return String.join(", ", names);
        }
        if (oid.equals(Extension.extendedKeyUsage)) {
            List<String> names = new ArrayList<>();
            for (KeyPurposeId id : ExtendedKeyUsage.getInstance(extension.getParsedValue()).getUsages()) {
                names.add(id.equals(KeyPurposeId.id_kp_clientAuth) ? "clientAuth"
                        : id.equals(KeyPurposeId.id_kp_emailProtection) ? "emailProtection" : id.getId());
            }
            return String.join(", ", names);
        }
        if (oid.equals(Extension.subjectKeyIdentifier)) {
            return hex(SubjectKeyIdentifier.getInstance(extension.getParsedValue()).getKeyIdentifier());
        }
        if (oid.equals(Extension.authorityKeyIdentifier)) {
            return hex(AuthorityKeyIdentifier.getInstance(extension.getParsedValue()).getKeyIdentifierOctets());
        }
        if (oid.equals(Extension.altSignatureAlgorithm)) {
            return CryptoSupport.algorithmName(
                    AltSignatureAlgorithm.getInstance(extension.getParsedValue()).getAlgorithm().getAlgorithm());
        }
        return size + " bytes";
    }

    private static String hex(byte[] data) {
        return data == null ? "" : HexFormat.of().formatHex(data);
    }
}
