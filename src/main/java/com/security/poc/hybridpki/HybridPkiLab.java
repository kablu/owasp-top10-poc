package com.security.poc.hybridpki;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.springframework.stereotype.Service;

import com.security.poc.hybridpki.LabReport.NamedArtifact;
import com.security.poc.hybridpki.LabReport.SizeRow;
import com.security.poc.hybridpki.LabReport.Step;

/**
 * The migration scenario end to end: three hierarchies, one user with three kinds of
 * CSR, the RA decision, issuance, verification by old and new clients, and attacks.
 *
 * <p>Lab state is in memory. {@link #run()} replaces all CAs, so certificates from an
 * earlier run stop verifying.
 */
@Service
public class HybridPkiLab {

    /** What the RA answered. certificate is null when the CSR was rejected. */
    public record Issued(boolean approved, String issuedBy, String reason, List<Check> checks,
            ArtifactView certificate) {
    }

    private record Hierarchy(CertificateAuthority root, CertificateAuthority sub) {
    }

    private Map<HierarchyType, Hierarchy> hierarchies;
    private LabReport report;

    /** The last run; the first call starts one. */
    public synchronized LabReport report() throws Exception {
        return report != null ? report : run();
    }

    /** Builds everything from scratch and records each step. */
    public synchronized LabReport run() throws Exception {
        long begin = System.nanoTime();
        List<Step> steps = new ArrayList<>();
        Map<HierarchyType, Hierarchy> built = new EnumMap<>(HierarchyType.class);

        String[] what = {
            "Create an RSA-2048 root, self-sign it, and let it sign an RSA-2048 Sub CA.",
            "Create an ML-DSA-87 root, self-sign it, and let it sign an ML-DSA-65 Sub CA.",
            "Create a root and a Sub CA that each own TWO key pairs: RSA-2048 and ML-DSA. "
                    + "Every certificate gets two signatures."
        };
        String[] why = {
            "This is the PKI you have today. It keeps serving software that only knows RSA.",
            "The target of the migration. Root is ML-DSA-87 because it lives longest. Old software cannot read it.",
            "One certificate that old software accepts (it reads RSA and skips the non-critical extensions) and "
                    + "upgraded software can verify with ML-DSA. The issuer field holds one name, so ONE CA must own both keys."
        };
        for (HierarchyType type : HierarchyType.values()) {
            long start = System.nanoTime();
            CertificateAuthority root = CertificateAuthority.createRoot(type);
            Hierarchy hierarchy = new Hierarchy(root, root.createSubCa());
            built.put(type, hierarchy);
            steps.add(new Step(steps.size() + 1, type.label() + " hierarchy", what[type.ordinal()], why[type.ordinal()],
                    millis(start), List.of(), List.of(), List.of(
                            artifact(type.label() + " Root CA certificate", hierarchy.root().certificate()),
                            artifact(type.label() + " Sub CA certificate", hierarchy.sub().certificate()))));
        }
        hierarchies = built;

        List<SizeRow> sizes = new ArrayList<>();
        X509CertificateHolder genuineHybrid = null;
        for (HierarchyType type : HierarchyType.values()) {
            long start = System.nanoTime();
            PKCS10CertificationRequest csr = CsrFactory.create("Test User", KeyBundle.generate(type, "ML-DSA-65"));
            steps.add(new Step(steps.size() + 1, "User sends a CSR: " + type.label(),
                    "The user generates " + describeKeys(type) + " and signs the CSR with "
                            + (type == HierarchyType.HYBRID ? "both private keys." : "the private key."),
                    "The CSR carries the user's public key(s). The private keys never leave the user, which is why the "
                            + "CA cannot change the algorithm on the user's behalf.",
                    millis(start), List.of(), List.of(),
                    List.of(new NamedArtifact("User CSR", ArtifactView.of(csr)))));

            start = System.nanoTime();
            RegistrationAuthority.Decision decision = RegistrationAuthority.review(csr);
            X509CertificateHolder cert = issue(decision, csr);
            if (type == HierarchyType.HYBRID) {
                genuineHybrid = cert;
            }
            steps.add(new Step(steps.size() + 1, "RA reviews the CSR and the " + decision.route().label()
                    + " Sub CA issues", decision.reason() + ".",
                    "The key algorithm inside the CSR decides the hierarchy. Validity: "
                            + decision.route().userValidityDays() + " days.",
                    millis(start), decision.checks(), List.of(),
                    List.of(artifact("User certificate", cert))));

            start = System.nanoTime();
            List<ChainVerifier.Result> verified = verifyAll(cert);
            steps.add(new Step(steps.size() + 1, "Clients verify the " + type.label() + " certificate",
                    "The same chain (user, Sub CA, root) is given to three kinds of client.", verifyNote(type),
                    millis(start), List.of(), verified, List.of()));
            sizes.add(new SizeRow(type.label(), built.get(type).root().certificate().getEncoded().length,
                    built.get(type).sub().certificate().getEncoded().length, cert.getEncoded().length,
                    csr.getEncoded().length));
        }

        long start = System.nanoTime();
        List<Check> rejected = new ArrayList<>();
        for (RejectedCsr bad : rejectedCsrs()) {
            RegistrationAuthority.Decision decision = RegistrationAuthority.review(bad.csr());
            rejected.add(new Check(bad.name(), !decision.approved(),
                    decision.approved() ? "WRONGLY APPROVED" : "Rejected: " + decision.reason()));
        }
        steps.add(new Step(steps.size() + 1, "CSRs the RA must refuse",
                "Weak, unknown, tampered and unproven requests are sent to the RA.",
                "A tick means the RA refused the request, as it should.", millis(start), List.copyOf(rejected),
                List.of(), List.of()));

        List<LabReport.Attack> attacks = AttackSimulator.run(built.get(HierarchyType.HYBRID).sub(),
                built.get(HierarchyType.LEGACY_RSA).sub(), genuineHybrid, this::verifyAll);
        report = new LabReport(Instant.now().toString(), millis(begin), List.copyOf(steps), attacks,
                List.copyOf(sizes));
        return report;
    }

    /** Plays the user: new keys and a CSR. The private keys are dropped; only the CSR is needed here. */
    public ArtifactView createCsr(HierarchyType type, String commonName) throws Exception {
        if (commonName == null || commonName.isBlank() || commonName.length() > 64) {
            throw new IllegalArgumentException("name must be 1 to 64 characters");
        }
        return ArtifactView.of(CsrFactory.create(commonName.strip(), KeyBundle.generate(type, "ML-DSA-65")));
    }

    /** RA + CA for a CSR from outside. */
    public synchronized Issued submitCsr(String csrPem) throws Exception {
        report();
        PKCS10CertificationRequest csr = CryptoSupport.fromPem(csrPem, PKCS10CertificationRequest.class);
        RegistrationAuthority.Decision decision = RegistrationAuthority.review(csr);
        if (!decision.approved()) {
            return new Issued(false, null, decision.reason(), decision.checks(), null);
        }
        X509CertificateHolder cert = issue(decision, csr);
        return new Issued(true, cert.getIssuer().toString(), decision.reason(), decision.checks(),
                ArtifactView.of(cert));
    }

    public ChainVerifier.Result verify(ClientType client, String certificatePem) throws Exception {
        return verify(client, CryptoSupport.fromPem(certificatePem, X509CertificateHolder.class));
    }

    /** Decodes any certificate or CSR, also ones this lab did not create. */
    public ArtifactView inspect(String pem) throws Exception {
        Object parsed = CryptoSupport.fromPem(pem, Object.class);
        try {
            if (parsed instanceof X509CertificateHolder cert) {
                return ArtifactView.of(cert);
            }
            if (parsed instanceof PKCS10CertificationRequest csr) {
                return ArtifactView.of(csr);
            }
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("The certificate or CSR content could not be decoded");
        }
        throw new IllegalArgumentException("Only a certificate or a CSR can be inspected");
    }

    private X509CertificateHolder issue(RegistrationAuthority.Decision decision, PKCS10CertificationRequest csr)
            throws Exception {
        return hierarchies.get(decision.route()).sub()
                .issueUser(csr.getSubject(), csr.getSubjectPublicKeyInfo(), decision.alternativeKey());
    }

    private List<ChainVerifier.Result> verifyAll(X509CertificateHolder cert) {
        return Arrays.stream(ClientType.values()).map(client -> verify(client, cert)).toList();
    }

    private synchronized ChainVerifier.Result verify(ClientType client, X509CertificateHolder cert) {
        if (hierarchies != null) {
            for (Hierarchy hierarchy : hierarchies.values()) {
                if (hierarchy.sub().certificate().getSubject().equals(cert.getIssuer())) {
                    return ChainVerifier.verify(client, cert, hierarchy.sub().certificate(),
                            hierarchy.root().certificate());
                }
            }
        }
        return new ChainVerifier.Result(client, client.label(), false,
                List.of(Check.fail("Issuer is a known Sub CA", "Unknown issuer: " + cert.getIssuer())));
    }

    private record RejectedCsr(String name, PKCS10CertificationRequest csr) {
    }

    private static List<RejectedCsr> rejectedCsrs() throws Exception {
        KeyBundle user = KeyBundle.generate(HierarchyType.HYBRID, "ML-DSA-65");
        KeyBundle other = KeyBundle.generate(HierarchyType.PQC, "ML-DSA-65");
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC", CryptoSupport.BC);
        ec.initialize(256);

        PKCS10CertificationRequest good = CsrFactory.create("Test User", new KeyBundle(user.rsa(), null));
        byte[] changed = CryptoSupport.changeSubject(good.getEncoded(), good.getSubject());
        // RSA half is honest; the ML-DSA public key belongs to somebody else.
        KeyBundle mismatched = new KeyBundle(user.rsa(),
                new KeyPair(other.mlDsa().getPublic(), user.mlDsa().getPrivate()));
        return List.of(
                new RejectedCsr("RSA-1024 key", CsrFactory.create("Weak", new KeyBundle(KeyBundle.rsa(1024), null))),
                new RejectedCsr("ML-DSA-44 key (below policy)",
                        CsrFactory.create("Low level", KeyBundle.generate(HierarchyType.PQC, "ML-DSA-44"))),
                new RejectedCsr("Elliptic curve key (not in policy)", ecCsr(ec.generateKeyPair())),
                new RejectedCsr("CSR changed after signing", new PKCS10CertificationRequest(changed)),
                new RejectedCsr("Hybrid CSR with someone else's ML-DSA key", CsrFactory.create("Thief", mismatched)));
    }

    private static PKCS10CertificationRequest ecCsr(KeyPair keys) throws Exception {
        return new JcaPKCS10CertificationRequestBuilder(
                new X500Name("CN=EC User"), keys.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withECDSA")
                        .setProvider(CryptoSupport.BC).build(keys.getPrivate()));
    }

    private static NamedArtifact artifact(String name, X509CertificateHolder cert) throws Exception {
        return new NamedArtifact(name, ArtifactView.of(cert));
    }

    private static String describeKeys(HierarchyType type) {
        return switch (type) {
            case LEGACY_RSA -> "one RSA-2048 key pair";
            case PQC -> "one ML-DSA-65 key pair";
            case HYBRID -> "two key pairs, RSA-2048 and ML-DSA-65,";
        };
    }

    private static String verifyNote(HierarchyType type) {
        return switch (type) {
            case LEGACY_RSA -> "The strict client refuses even a genuine RSA-only certificate: it has no quantum-safe "
                    + "signature. Switch clients to strict only after their users have migrated.";
            case PQC -> "The old client fails because it does not know ML-DSA. That is why a big-bang switch does "
                    + "not work.";
            case HYBRID -> "All three accept it. The old client is compatible, but not protected: see the attacks.";
        };
    }

    private static long millis(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000;
    }
}
