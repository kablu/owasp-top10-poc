package com.security.poc.hybridpki;

/** Three kinds of software that may receive the same certificate. */
public enum ClientType {

    /** Not upgraded: knows SHA256withRSA only, and skips the ML-DSA extensions it does not recognise. */
    OLD("Old client (RSA only)"),
    /** VULNERABLE: checks ML-DSA when present, but accepts a certificate without it. */
    LAX("Upgraded, ML-DSA optional (VULNERABLE)"),
    /** SECURE: every certificate must have a valid ML-DSA signature. */
    STRICT("Upgraded, ML-DSA mandatory (SECURE)");

    private final String label;

    ClientType(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
