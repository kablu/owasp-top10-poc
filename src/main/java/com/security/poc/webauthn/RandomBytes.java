package com.security.poc.webauthn;

import com.yubico.webauthn.data.ByteArray;
import java.security.SecureRandom;

/** Cryptographically strong random bytes for user handles (challenges come from the library). */
final class RandomBytes {
    private static final SecureRandom RANDOM = new SecureRandom();

    private RandomBytes() {}

    static ByteArray generate(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return new ByteArray(bytes);
    }
}
