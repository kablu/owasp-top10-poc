package com.security.poc.hybridpki;

import java.util.List;

/** The complete run, step by step. The JSON API, the HTML page and the console all show this object. */
public record LabReport(String createdAt, long totalMillis, List<Step> steps, List<Attack> attacks,
        List<SizeRow> sizes) {

    /**
     * @param what what happened
     * @param why  why it matters
     */
    public record Step(int number, String title, String what, String why, long millis, List<Check> checks,
            List<ChainVerifier.Result> verifications, List<NamedArtifact> artifacts) {
    }

    public record NamedArtifact(String name, ArtifactView view) {
    }

    /** One certificate shown to all clients; genuine is false when the CA never issued it. */
    public record Attack(String name, String description, boolean genuine, List<ChainVerifier.Result> results,
            NamedArtifact certificate) {
    }

    public record SizeRow(String hierarchy, int rootBytes, int subBytes, int userBytes, int csrBytes) {
    }
}
