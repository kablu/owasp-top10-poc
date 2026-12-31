package com.security.poc.hybridpki;

/**
 * The three CA hierarchies that run side by side during the migration.
 * The key(s) inside a CSR decide which one issues the certificate.
 */
public enum HierarchyType {

    /** Today's PKI. Broken once a large quantum computer exists. */
    LEGACY_RSA("Legacy RSA", "RSA-2048", null, 90),
    /** Pure post-quantum. Old software cannot read it. */
    PQC("PQC", null, "ML-DSA", 365),
    /** Both in ONE certificate: RSA in the normal fields, ML-DSA in extensions. */
    HYBRID("Hybrid", "RSA-2048", "ML-DSA", 180);

    private final String label;
    private final String rsa;
    private final String mlDsa;
    private final int userValidityDays;

    HierarchyType(String label, String rsa, String mlDsa, int userValidityDays) {
        this.label = label;
        this.rsa = rsa;
        this.mlDsa = mlDsa;
        this.userValidityDays = userValidityDays;
    }

    public String label() {
        return label;
    }

    boolean hasRsa() {
        return rsa != null;
    }

    boolean hasMlDsa() {
        return mlDsa != null;
    }

    public int userValidityDays() {
        return userValidityDays;
    }
}
