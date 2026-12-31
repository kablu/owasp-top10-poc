package com.security.poc.hybridpki;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.Signature;
import java.util.List;

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class HybridPkiLabTest {

    private static final HybridPkiLab LAB = new HybridPkiLab();
    private static LabReport report;

    @BeforeAll
    static void run() throws Exception {
        report = LAB.run();
    }

    @ParameterizedTest
    @EnumSource(HierarchyType.class)
    void csrKeysDecideTheIssuer(HierarchyType type) throws Exception {
        HybridPkiLab.Issued issued = LAB.submitCsr(LAB.createCsr(type, "Asha").pem());

        assertThat(issued.approved()).isTrue();
        assertThat(issued.issuedBy()).isEqualTo("O=PKI Lab,CN=" + type.label() + " Sub CA");
        int expected = type == HierarchyType.HYBRID ? 2 : 1;
        assertThat(issued.certificate().publicKeys()).hasSize(expected);
        assertThat(issued.certificate().signatures()).hasSize(expected);
    }

    @Test
    void genuineCertificatesPerClient() {
        assertThat(accepted("Clients verify the Legacy RSA")).containsExactly(true, true, false);
        assertThat(accepted("Clients verify the PQC")).containsExactly(false, true, true);
        assertThat(accepted("Clients verify the Hybrid")).containsExactly(true, true, true);
    }

    @Test
    void attacksPerClient() {
        List<List<Boolean>> table = report.attacks().stream()
                .map(a -> a.results().stream().map(ChainVerifier.Result::accepted).toList()).toList();
        assertThat(table).containsExactly(
                List.of(true, true, true),      // genuine
                List.of(true, false, false),    // wrong ML-DSA signature
                List.of(true, true, false),     // ML-DSA stripped: only the strict client notices
                List.of(true, true, false),     // legacy RSA hierarchy
                List.of(false, false, false));  // tampered
    }

    @Test
    void badCsrsAreAllRefused() {
        assertThat(report.steps().get(report.steps().size() - 1).checks()).hasSize(5).allMatch(Check::passed);
    }

    /** The view claims which bytes each signature covers. Prove it with plain java.security.Signature. */
    @Test
    void displayedSignedBytesAreTheRealOnes() throws Exception {
        PKCS10CertificationRequest csr = CryptoSupport.fromPem(LAB.createCsr(HierarchyType.HYBRID, "Asha").pem(),
                PKCS10CertificationRequest.class);
        ArtifactView csrView = ArtifactView.of(csr);
        assertThat(csrView.signatures()).hasSize(2);
        assertThat(valid(csrView.publicKeys().get(1).hex(), csrView.signatures().get(1).hex(),
                CryptoSupport.bytesCoveredByAlternativeSignature(csr))).isTrue();

        X509CertificateHolder user = CryptoSupport.fromPem(LAB.submitCsr(csrView.pem()).certificate().pem(),
                X509CertificateHolder.class);
        ArtifactView sub = report.steps().get(HierarchyType.HYBRID.ordinal()).artifacts().get(1).view();
        byte[] covered = CryptoSupport.bytesCoveredByAlternativeSignature(user);
        String signature = ArtifactView.of(user).signatures().get(1).hex();
        assertThat(valid(sub.publicKeys().get(1).hex(), signature, covered)).isTrue();
        covered[covered.length - 1] ^= 1;
        assertThat(valid(sub.publicKeys().get(1).hex(), signature, covered)).isFalse();
    }

    @Test
    void specialCharactersInNameStayInOneField() throws Exception {
        ArtifactView csr = LAB.createCsr(HierarchyType.LEGACY_RSA, "a,CN=admin");
        assertThat(csr.subject()).isEqualTo("O=PKI Lab,CN=a\\,CN\\=admin");
    }

    @Test
    void certificateFromAnEarlierRunIsRefused() throws Exception {
        HybridPkiLab lab = new HybridPkiLab();
        String pem = lab.submitCsr(lab.createCsr(HierarchyType.HYBRID, "Asha").pem()).certificate().pem();
        assertThat(lab.verify(ClientType.STRICT, pem).accepted()).isTrue();
        lab.run();
        assertThat(lab.verify(ClientType.OLD, pem).accepted()).isFalse();
        assertThat(lab.verify(ClientType.STRICT, pem).accepted()).isFalse();
    }

    @Test
    void garbageIsACallerError() {
        for (String bad : new String[] {"", "hello", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}) {
            assertThatThrownBy(() -> LAB.submitCsr(bad)).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> LAB.inspect(bad)).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> LAB.verify(ClientType.STRICT, bad)).isInstanceOf(IllegalArgumentException.class);
        }
    }

    private static boolean valid(String keyHex, String signatureHex, byte[] data) throws Exception {
        var hex = java.util.HexFormat.of();
        Signature verifier = Signature.getInstance("ML-DSA-65", CryptoSupport.BC);
        verifier.initVerify(CryptoSupport.publicKey(
                org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(hex.parseHex(keyHex))));
        verifier.update(data);
        return verifier.verify(hex.parseHex(signatureHex));
    }

    private static List<Boolean> accepted(String title) {
        return report.steps().stream().filter(s -> s.title().startsWith(title)).findFirst().orElseThrow()
                .verifications().stream().map(ChainVerifier.Result::accepted).toList();
    }
}
