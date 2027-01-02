package com.security.poc.webauthn;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * JSON API for the passkey ceremonies.
 *
 * <pre>
 * POST /webauthn/register/start?username=..     -> PublicKeyCredentialCreationOptions (for navigator.credentials.create)
 * POST /webauthn/register/finish?username=..     (body: credential JSON) -> stores the public key
 * POST /webauthn/secure/login/start?username=..  -> assertion options, fresh challenge
 * POST /webauthn/secure/login/finish?username=.. (body: assertion JSON)  -> verified, challenge consumed
 * POST /webauthn/vuln/login/start?username=..    -> assertion options, FIXED challenge (replayable)
 * POST /webauthn/vuln/login/finish?username=..   (body: assertion JSON)  -> verified, NOT consumed
 * GET  /webauthn/credentials?username=..         -> stored public credentials (no secrets)
 * POST /webauthn/reset                            -> clear the in-memory store
 * </pre>
 */
@RestController
@RequestMapping("/webauthn")
public class WebAuthnController {

    private final WebAuthnService service;

    public WebAuthnController(WebAuthnService service) {
        this.service = service;
    }

    @PostMapping(value = "/register/start", produces = MediaType.APPLICATION_JSON_VALUE)
    public String registerStart(@RequestParam String username) {
        return service.startRegistration(require(username));
    }

    @PostMapping(value = "/register/finish", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> registerFinish(@RequestParam String username, @RequestBody String body) {
        return service.finishRegistration(require(username), body);
    }

    @PostMapping(value = "/secure/login/start", produces = MediaType.APPLICATION_JSON_VALUE)
    public String secureLoginStart(@RequestParam String username) {
        return service.startSecureLogin(require(username));
    }

    @PostMapping(value = "/secure/login/finish", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> secureLoginFinish(@RequestParam String username, @RequestBody String body) {
        return service.finishSecureLogin(require(username), body);
    }

    @PostMapping(value = "/vuln/login/start", produces = MediaType.APPLICATION_JSON_VALUE)
    public String vulnLoginStart(@RequestParam String username) {
        return service.startVulnerableLogin(require(username));
    }

    @PostMapping(value = "/vuln/login/finish", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> vulnLoginFinish(@RequestParam String username, @RequestBody String body) {
        return service.finishVulnerableLogin(require(username), body);
    }

    @GetMapping(value = "/credentials", produces = MediaType.APPLICATION_JSON_VALUE)
    public JsonNode credentials(@RequestParam String username) {
        return service.credentialsFor(require(username));
    }

    @PostMapping(value = "/reset", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> reset() {
        service.reset();
        return Map.of("reset", true);
    }

    private static String require(String username) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("username is required");
        }
        return username.trim();
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> badRequest(IllegalArgumentException e) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error", e.getMessage()));
    }
}
