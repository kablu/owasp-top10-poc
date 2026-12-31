package com.security.poc.hybridpki;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

/**
 * The key pairs of one entity (a CA or a user). RSA is null for PQC, ML-DSA is
 * null for legacy RSA, and a hybrid entity has both. The two pairs are generated
 * independently: breaking one says nothing about the other.
 */
record KeyBundle(KeyPair rsa, KeyPair mlDsa) {

    static KeyBundle generate(HierarchyType type, String mlDsaLevel) throws GeneralSecurityException {
        return new KeyBundle(
                type.hasRsa() ? rsa(2048) : null,
                type.hasMlDsa() ? mlDsa(mlDsaLevel) : null);
    }

    static KeyPair rsa(int bits) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", CryptoSupport.BC);
        generator.initialize(bits);
        return generator.generateKeyPair();
    }

    static KeyPair mlDsa(String level) throws GeneralSecurityException {
        return KeyPairGenerator.getInstance(level, CryptoSupport.BC).generateKeyPair();
    }

    /** The key that goes in the certificate's normal public key field. */
    KeyPair primary() {
        return rsa != null ? rsa : mlDsa;
    }

    /** The key that goes in the subjectAltPublicKeyInfo extension, or null if not hybrid. */
    KeyPair alternative() {
        return rsa != null ? mlDsa : null;
    }
}
