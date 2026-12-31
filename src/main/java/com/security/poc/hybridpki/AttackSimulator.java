package com.security.poc.hybridpki;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;

/**
 * "What if a quantum computer breaks RSA tomorrow?" Simulated by handing the attacker
 * the RSA private keys of this lab's own Sub CAs. The attacker never gets an ML-DSA key.
 */
final class AttackSimulator {

    private static final X500Name VICTIM = new X500Name("O=PKI Lab,CN=Forged Admin");

    private AttackSimulator() {
    }

    static List<LabReport.Attack> run(CertificateAuthority hybridSub, CertificateAuthority legacySub,
            X509CertificateHolder genuine, Function<X509CertificateHolder, List<ChainVerifier.Result>> verifyAll)
            throws Exception {
        KeyBundle attacker = KeyBundle.generate(HierarchyType.HYBRID, "ML-DSA-65");
        ContentSigner stolenRsa = CryptoSupport.signer(hybridSub.keys().rsa().getPrivate());
        SubjectPublicKeyInfo attackerMlDsa = CryptoSupport.info(attacker.mlDsa().getPublic());

        List<LabReport.Attack> attacks = new ArrayList<>();
        attacks.add(attack("Genuine hybrid certificate", "Issued normally. Everyone should accept it.", true, genuine,
                verifyAll));
        attacks.add(attack("Forged: wrong ML-DSA signature",
                "Valid RSA signature from the broken CA key. The attacker signs the ML-DSA part with their own key.",
                false, forged(hybridSub, attacker, attackerMlDsa)
                        .build(stolenRsa, false, CryptoSupport.signer(attacker.mlDsa().getPrivate())), verifyAll));
        attacks.add(attack("Forged: ML-DSA part left out (stripping)",
                "Valid RSA signature, and no ML-DSA signature at all. This is what separates the vulnerable "
                        + "client from the secure one.",
                false, forged(hybridSub, attacker, null).build(stolenRsa), verifyAll));
        attacks.add(attack("Forged: legacy RSA hierarchy",
                "The same attack on the old RSA Sub CA. RSA-only certificates have nothing left to protect them, "
                        + "which is why the legacy hierarchy must be retired.",
                false, forged(legacySub, attacker, null)
                        .build(CryptoSupport.signer(legacySub.keys().rsa().getPrivate())), verifyAll));
        attacks.add(attack("Tampered: one byte changed",
                "The genuine certificate with one letter of the subject changed. Nobody should accept it.",
                false,
                new X509CertificateHolder(CryptoSupport.changeSubject(genuine.getEncoded(), genuine.getSubject())), verifyAll));
        return List.copyOf(attacks);
    }

    private static X509v3CertificateBuilder forged(CertificateAuthority ca, KeyBundle attacker,
            SubjectPublicKeyInfo alternative) throws Exception {
        return CertificateAuthority.body(ca.certificate().getSubject(), ca.certificate().getSubjectPublicKeyInfo(),
                VICTIM, CryptoSupport.info(attacker.rsa().getPublic()), alternative, new BasicConstraints(false),
                Duration.ofDays(30));
    }

    private static LabReport.Attack attack(String name, String description, boolean genuine,
            X509CertificateHolder cert, Function<X509CertificateHolder, List<ChainVerifier.Result>> verifyAll)
            throws Exception {
        return new LabReport.Attack(name, description, genuine, verifyAll.apply(cert),
                new LabReport.NamedArtifact(name, ArtifactView.of(cert)));
    }
}
