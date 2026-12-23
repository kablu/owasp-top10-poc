package com.security.poc.wolfpkcs11;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * REST endpoints for wolfPKCS11 PKCS#11 token demo.
 *
 * <ul>
 *   <li>GET  /api/wolfpkcs11/status   — token connectivity check</li>
 *   <li>POST /api/wolfpkcs11/demo/ec  — EC-256 keygen + SHA256withECDSA sign/verify</li>
 *   <li>POST /api/wolfpkcs11/demo/rsa — RSA-2048 keygen + SHA256withRSA sign/verify</li>
 * </ul>
 *
 * <p>Requires JVM running in WSL (Linux) so the native wolfPKCS11 .so can load.
 */
@RestController
@RequestMapping("/api/wolfpkcs11")
public class WolfPkcs11Controller {

    private final WolfPkcs11Service service;

    public WolfPkcs11Controller(WolfPkcs11Service service) {
        this.service = service;
    }

    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> status() {
        return ResponseEntity.ok(service.status());
    }

    @PostMapping("/demo/ec")
    public ResponseEntity<Map<String, Object>> ecDemo() {
        try {
            return ResponseEntity.ok(service.runEcDemo());
        } catch (Exception e) {
            return ResponseEntity.internalServerError()
                    .body(Map.of("error", e.getMessage()));
        }
    }

    @PostMapping("/demo/rsa")
    public ResponseEntity<Map<String, Object>> rsaDemo() {
        try {
            return ResponseEntity.ok(service.runRsaDemo());
        } catch (Exception e) {
            return ResponseEntity.internalServerError()
                    .body(Map.of("error", e.getMessage()));
        }
    }
}
