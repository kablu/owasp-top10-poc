# WebAuthn / Passkey demo

A relying-party (RP) implementation of the W3C [Web Authentication](https://www.w3.org/TR/webauthn-3/)
ceremonies, built on the [Yubico java-webauthn-server](https://developers.yubico.com/java-webauthn-server/)
library. It maps to WSTG-ATHN-12 (Passkeys and WebAuthn).

## What it shows

Passwords are replaced by public-key cryptography. During registration the authenticator
creates a key pair and the server stores only the **public key**; the private key never
leaves the device. During login the server sends a random **challenge**, the authenticator
signs it, and the server verifies the signature. Relevant specs: WebAuthn Level 3,
COSE (RFC 9052) for the key format, CBOR (RFC 8949) for encoding.

The library performs every verification step the spec requires (signature, origin, RP ID
hash, user presence/verification). The demo's **vuln vs secure** contrast is on one rule —
challenge handling (WSTG-ATHN-12, "Test Challenge Handling"):

| Flow | Challenge | Replay of a captured assertion |
|------|-----------|--------------------------------|
| `secure` | fresh random per login, consumed once | **rejected** (no ceremony in progress) |
| `vuln`   | one fixed challenge, never consumed    | **accepted again** (the flaw) |

(The vuln relying party also turns off signature-counter clone detection, so the replay
demonstrates the challenge-reuse flaw in isolation rather than being caught by the counter.)

## Endpoints

```
GET  /webauthn                           browser page (register + login)
POST /webauthn/register/start?username=  -> PublicKeyCredentialCreationOptions
POST /webauthn/register/finish?username=    body: credential JSON
POST /webauthn/secure/login/start?username= -> assertion options (fresh challenge)
POST /webauthn/secure/login/finish?username= body: assertion JSON (challenge consumed)
POST /webauthn/vuln/login/start?username=    -> assertion options (fixed challenge)
POST /webauthn/vuln/login/finish?username=   body: assertion JSON (NOT consumed -> replayable)
GET  /webauthn/credentials?username=         stored public credentials (no secrets)
POST /webauthn/reset                         clear the in-memory store
```

## How to test

1. `./gradlew bootRun` (or run the jar), open <http://localhost:8080/webauthn>.
2. No hardware key? Chrome DevTools -> **WebAuthn** tab -> Enable -> add a **virtual
   authenticator** (ctap2, internal, resident key + user verification on).
3. Click **Register passkey**, then **Login (secure)**. Then **Replay attack on secure** —
   it is rejected. Then **Login (vuln)** and **Replay attack on vuln** — it is accepted twice.

The same can be driven headless with Playwright's CDP virtual authenticator
(`WebAuthn.addVirtualAuthenticator`); see the script referenced in the PR.

## Remediation (from WSTG-ATHN-12)

- Fresh random challenge per ceremony, bound to the session, accepted once.
- Verify origin, RP ID hash, ceremony type, signature and credential on every response.
- Treat a non-increasing signature counter as a clone signal.
- Make recovery/fallback methods at least as strong as the passkey.
- Require recent authentication to add/remove credentials; use opaque random user handles.
