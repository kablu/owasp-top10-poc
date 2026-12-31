package com.security.poc.hybridpki;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The whole lab in the console, without starting Spring:
 * <pre>
 *   ./gradlew hybridPkiDemo
 * </pre>
 * Certificates and CSRs (no private keys) are written to {@code out-hybrid/}.
 */
public final class HybridPkiRunner {

    private HybridPkiRunner() {
    }

    public static void main(String[] args) throws Exception {
        Path out = Files.createDirectories(Path.of(args.length > 0 ? args[0] : "out-hybrid"));
        LabReport report = new HybridPkiLab().run();

        for (LabReport.Step step : report.steps()) {
            System.out.printf("%n=== %d. %s (%d ms)%n", step.number(), step.title(), step.millis());
            System.out.println("What: " + step.what());
            System.out.println("Why : " + step.why());
            step.checks().forEach(HybridPkiRunner::print);
            step.verifications().forEach(HybridPkiRunner::print);
            for (LabReport.NamedArtifact artifact : step.artifacts()) {
                print(artifact);
                String file = "%02d-%s.pem".formatted(step.number(),
                        artifact.name().toLowerCase().replaceAll("[^a-z0-9]+", "-"));
                Files.writeString(out.resolve(file), artifact.view().pem());
                System.out.println("    file: " + out.resolve(file));
            }
        }

        System.out.println("\n=== Attacks: the attacker has the Sub CA's RSA private key");
        int number = 1;
        for (LabReport.Attack attack : report.attacks()) {
            System.out.printf("%n%s%n  %s%n", attack.name(), attack.description());
            attack.results().forEach(HybridPkiRunner::print);
            Files.writeString(out.resolve("attack-%d.pem".formatted(number++)), attack.certificate().view().pem());
        }

        System.out.println("\n=== Sizes in bytes");
        System.out.printf("%-12s %8s %8s %8s %8s%n", "Hierarchy", "Root", "Sub CA", "User", "CSR");
        report.sizes().forEach(row -> System.out.printf("%-12s %8d %8d %8d %8d%n", row.hierarchy(), row.rootBytes(),
                row.subBytes(), row.userBytes(), row.csrBytes()));
        System.out.println("\nTotal: " + report.totalMillis() + " ms. Files: " + out.toAbsolutePath());
    }

    private static void print(Check check) {
        System.out.printf("  [%s] %s: %s%n", check.passed() ? "ok" : "NO", check.rule(), check.detail());
    }

    private static void print(ChainVerifier.Result result) {
        System.out.printf("  %-40s %s%n", result.clientLabel(), result.accepted() ? "ACCEPTED" : "REFUSED");
        result.checks().forEach(HybridPkiRunner::print);
    }

    private static void print(LabReport.NamedArtifact artifact) {
        ArtifactView view = artifact.view();
        System.out.printf("  %s: %s, %d bytes%n", artifact.name(), view.subject(), view.sizeBytes());
        view.publicKeys().forEach(key -> System.out.printf("    %-6s key       %-14s %5d bytes  in %s%n", key.role(),
                key.algorithm(), key.sizeBytes(), key.storedIn()));
        view.signatures().forEach(sig -> System.out.printf("    %-6s signature %-14s %5d bytes  in %s, covers %d bytes%n",
                sig.role(), sig.algorithm(), sig.sizeBytes(), sig.storedIn(), sig.signedBytes()));
    }
}
