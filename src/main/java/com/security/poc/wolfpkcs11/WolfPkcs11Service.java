package com.security.poc.wolfpkcs11;

import com.security.poc.pki.HsmContext;
import org.springframework.stereotype.Service;

import java.security.*;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Demonstrates PKCS#11 operations via wolfPKCS11 token through Java's SunPKCS11 provider.
 *
 * <p>wolfPKCS11 is a software PKCS#11 token from wolfSSL that supports PQC algorithms
 * (ML-DSA, ML-KEM). EC and RSA are used here because SunPKCS11 bridges only standard
 * JCA algorithms; ML-DSA/ML-KEM require wolfJCE or the C API.
 *
 * <p><b>Key isolation</b>: private keys live in the wolfPKCS11 token; Java only holds
 * an opaque handle ({@code P11ECPrivateKeyInternal}) — the raw key bytes never enter
 * the JVM heap.
 */
@Service
public class WolfPkcs11Service {

    private static final String CFG_PATH = "/home/kablu/owasp-top10-poc/src/main/resources/wolfpkcs11.cfg";
    private static final char[] TOKEN_PIN = "1234".toCharArray();

    public Map<String, Object> runEcDemo() throws Exception {
        Map<String, Object> result = new LinkedHashMap<>();

        try (HsmContext ctx = new HsmContext(CFG_PATH, TOKEN_PIN)) {
            result.put("provider", ctx.providerName());

            // EC-256 keygen inside token
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", ctx.provider());
            kpg.initialize(256);
            KeyPair kp = kpg.generateKeyPair();
            result.put("keyAlgorithm", kp.getPublic().getAlgorithm());
            result.put("privateKeyClass", kp.getPrivate().getClass().getSimpleName());

            // Sign
            byte[] data = "wolfPKCS11 EC demo payload".getBytes();
            Signature sig = Signature.getInstance("SHA256withECDSA", ctx.provider());
            sig.initSign(kp.getPrivate());
            sig.update(data);
            byte[] signature = sig.sign();
            result.put("signatureBytes", signature.length);
            result.put("signatureB64", Base64.getEncoder().encodeToString(signature));

            // Verify
            sig.initVerify(kp.getPublic());
            sig.update(data);
            boolean valid = sig.verify(signature);
            result.put("verified", valid);
        }

        return result;
    }

    public Map<String, Object> runRsaDemo() throws Exception {
        Map<String, Object> result = new LinkedHashMap<>();

        try (HsmContext ctx = new HsmContext(CFG_PATH, TOKEN_PIN)) {
            result.put("provider", ctx.providerName());

            // RSA-2048 keygen inside token
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", ctx.provider());
            kpg.initialize(2048);
            KeyPair kp = kpg.generateKeyPair();
            result.put("keyAlgorithm", kp.getPublic().getAlgorithm());

            // Sign
            byte[] data = "wolfPKCS11 RSA demo payload".getBytes();
            Signature sig = Signature.getInstance("SHA256withRSA", ctx.provider());
            sig.initSign(kp.getPrivate());
            sig.update(data);
            byte[] signature = sig.sign();
            result.put("signatureBytes", signature.length);

            // Verify
            sig.initVerify(kp.getPublic());
            sig.update(data);
            boolean valid = sig.verify(signature);
            result.put("verified", valid);
        }

        return result;
    }

    public Map<String, Object> status() {
        Map<String, Object> result = new LinkedHashMap<>();
        try (HsmContext ctx = new HsmContext(CFG_PATH, TOKEN_PIN)) {
            result.put("status", "connected");
            result.put("provider", ctx.providerName());
            result.put("tokenEntries", ctx.keyStore().size());
        } catch (Exception e) {
            result.put("status", "error");
            result.put("error", e.getMessage());
        }
        return result;
    }
}
