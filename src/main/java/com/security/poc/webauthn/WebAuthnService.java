package com.security.poc.webauthn;

import com.fasterxml.jackson.databind.JsonNode;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.data.UserVerificationRequirement;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Service;

/**
 * The relying party (RP) side of WebAuthn, per the W3C Web Authentication spec.
 *
 * <p>Registration: the authenticator makes a key pair; the RP stores the public key.
 * Authentication: the RP sends a random challenge, the authenticator signs it, the RP
 * verifies the signature against the stored public key. The Yubico library runs every
 * verification step the spec requires (signature, origin, RP ID hash, user presence).
 *
 * <p>The vuln vs secure contrast here is on ONE spec rule: challenge handling
 * (WSTG-ATHN-12, "Test Challenge Handling"). The secure flow issues a fresh random
 * challenge per login and consumes it once; the vuln flow reuses a fixed challenge and
 * never consumes it, so a captured assertion can be replayed.
 */
@Service
public class WebAuthnService {

    private final InMemoryCredentialStore store = new InMemoryCredentialStore();
    private final RelyingParty rp;
    private final RelyingParty vulnRp;   // same RP, but clone/counter detection off (see vuln login)

    // Pending ceremonies (demo: keyed by username; a real RP keys by a server-side session).
    private final Map<String, PublicKeyCredentialCreationOptions> pendingRegistrations = new ConcurrentHashMap<>();
    private final Map<String, AssertionRequest> pendingSecureLogins = new ConcurrentHashMap<>();

    // The vulnerability: one fixed assertion request, reused forever, so responses replay.
    private AssertionRequest fixedVulnerableRequest;

    public WebAuthnService() {
        RelyingPartyIdentity identity = RelyingPartyIdentity.builder()
                .id("localhost")              // RP ID: the origin's registrable domain
                .name("OWASP PoC Passkey Lab")
                .build();
        this.rp = RelyingParty.builder()
                .identity(identity)
                .credentialRepository(store)
                .origins(java.util.Set.of("http://localhost:8080"))  // the spec's origin check
                .allowOriginPort(true)
                .build();
        // The vulnerable relying party ALSO turns off signature-counter (clone) detection,
        // so the only thing standing between a captured assertion and a replay is the
        // challenge. That isolates the challenge-handling flaw for the demo.
        this.vulnRp = RelyingParty.builder()
                .identity(identity)
                .credentialRepository(store)
                .origins(java.util.Set.of("http://localhost:8080"))
                .allowOriginPort(true)
                .validateSignatureCounter(false)
                .build();
    }

    // ----------------------------- Registration -----------------------------

    public String startRegistration(String username) {
        ByteArray userHandle = store.userHandleFor(username);
        PublicKeyCredentialCreationOptions options = rp.startRegistration(StartRegistrationOptions.builder()
                .user(UserIdentity.builder()
                        .name(username)
                        .displayName(username)
                        .id(userHandle)                 // opaque, random; never an email
                        .build())
                .authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                        .residentKey(ResidentKeyRequirement.PREFERRED)
                        .userVerification(UserVerificationRequirement.PREFERRED)
                        .build())
                .build());
        pendingRegistrations.put(username, options);
        try {
            return options.toCredentialsCreateJson();
        } catch (Exception e) {
            throw new IllegalStateException("could not serialize creation options", e);
        }
    }

    public Map<String, Object> finishRegistration(String username, String responseJson) {
        PublicKeyCredentialCreationOptions request = pendingRegistrations.remove(username);
        if (request == null) {
            throw new IllegalArgumentException("no registration in progress for " + username);
        }
        try {
            PublicKeyCredential<com.yubico.webauthn.data.AuthenticatorAttestationResponse,
                    com.yubico.webauthn.data.ClientRegistrationExtensionOutputs> pkc =
                    PublicKeyCredential.parseRegistrationResponseJson(responseJson);
            RegistrationResult result = rp.finishRegistration(FinishRegistrationOptions.builder()
                    .request(request)
                    .response(pkc)
                    .build());
            RegisteredCredential credential = RegisteredCredential.builder()
                    .credentialId(result.getKeyId().getId())
                    .userHandle(request.getUser().getId())
                    .publicKeyCose(result.getPublicKeyCose())
                    .signatureCount(result.getSignatureCount())
                    .build();
            store.store(new InMemoryCredentialStore.StoredCredential(username, request.getUser().getId(),
                    result.getKeyId().getId(), credential, result.getSignatureCount(), Instant.now().toString()));
            return Map.of("registered", true, "credentialId", result.getKeyId().getId().getBase64Url());
        } catch (RegistrationFailedException e) {
            throw new IllegalArgumentException("registration verification failed: " + e.getMessage(), e);
        } catch (Exception e) {
            throw new IllegalArgumentException("could not parse registration response: " + e.getMessage(), e);
        }
    }

    // --------------------------- Secure login ---------------------------

    public String startSecureLogin(String username) {
        AssertionRequest request = rp.startAssertion(StartAssertionOptions.builder()
                .username(username)
                .build());
        pendingSecureLogins.put(username, request);   // fresh challenge, stored to be consumed once
        try {
            return request.toCredentialsGetJson();
        } catch (Exception e) {
            throw new IllegalStateException("could not serialize assertion options", e);
        }
    }

    public Map<String, Object> finishSecureLogin(String username, String responseJson) {
        AssertionRequest request = pendingSecureLogins.remove(username);  // consume: replay will fail
        if (request == null) {
            throw new IllegalArgumentException("no login in progress (challenge already used or expired)");
        }
        return verify(request, responseJson, "secure");
    }

    // --------------------------- Vulnerable login ---------------------------

    public String startVulnerableLogin(String username) {
        if (fixedVulnerableRequest == null) {
            fixedVulnerableRequest = rp.startAssertion(StartAssertionOptions.builder().username(username).build());
        }
        try {
            return fixedVulnerableRequest.toCredentialsGetJson();   // SAME challenge every time
        } catch (Exception e) {
            throw new IllegalStateException("could not serialize assertion options", e);
        }
    }

    public Map<String, Object> finishVulnerableLogin(String username, String responseJson) {
        if (fixedVulnerableRequest == null) {
            throw new IllegalArgumentException("call vuln login start first");
        }
        // NOT consumed: the same response can be replayed again and again.
        return verify(fixedVulnerableRequest, responseJson, "vuln");
    }

    private Map<String, Object> verify(AssertionRequest request, String responseJson, String mode) {
        RelyingParty verifier = "vuln".equals(mode) ? vulnRp : rp;
        try {
            PublicKeyCredential<com.yubico.webauthn.data.AuthenticatorAssertionResponse,
                    com.yubico.webauthn.data.ClientAssertionExtensionOutputs> pkc =
                    PublicKeyCredential.parseAssertionResponseJson(responseJson);
            AssertionResult result = verifier.finishAssertion(FinishAssertionOptions.builder()
                    .request(request)
                    .response(pkc)
                    .build());
            if (result.isSuccess()) {
                store.updateSignatureCount(result.getCredential().getCredentialId(), result.getSignatureCount());
                return Map.of("authenticated", true, "username", result.getUsername(), "mode", mode);
            }
            return Map.of("authenticated", false, "mode", mode);
        } catch (AssertionFailedException e) {
            throw new IllegalArgumentException("assertion verification failed: " + e.getMessage(), e);
        } catch (Exception e) {
            throw new IllegalArgumentException("could not parse assertion response: " + e.getMessage(), e);
        }
    }

    // --------------------------- Helpers for UI/tests ---------------------------

    public JsonNode credentialsFor(String username) {
        com.fasterxml.jackson.databind.node.ArrayNode arr =
                com.fasterxml.jackson.databind.json.JsonMapper.builder().build().createArrayNode();
        for (InMemoryCredentialStore.StoredCredential c : store.forUsername(username)) {
            com.fasterxml.jackson.databind.node.ObjectNode node = arr.addObject();
            node.put("credentialId", c.credentialId().getBase64Url());
            node.put("signatureCount", c.signatureCount());
            node.put("createdAt", c.createdAt());
            // Decode the stored COSE_Key (RFC 9052 / CBOR RFC 8949) into readable fields.
            node.set("coseKey", com.fasterxml.jackson.databind.json.JsonMapper.builder().build()
                    .valueToTree(CoseKey.decode(c.credential().getPublicKeyCose())));
            node.put("coseKeyBase64Url", c.credential().getPublicKeyCose().getBase64Url());
        }
        return arr;
    }

    public void reset() {
        store.clear();
        pendingRegistrations.clear();
        pendingSecureLogins.clear();
        fixedVulnerableRequest = null;
    }
}
