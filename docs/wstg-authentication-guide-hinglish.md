# WSTG — Authentication Testing (Hinglish guide)

Source: OWASP WSTG, `master/document/08-Authentication` (ye naya WSTG 5.0 draft hai; stable 4.2 mein 10 sections the, yahan 13 hain — MFA, SAML, Passkeys, OIDC naye jude hain).

**Authentication = "tum wahi ho jo hone ka daava kar rahe ho" ye saabit karna.** Yahan 13 tarah ki galtiyan test hoti hain. Har section ke niche: *kya hai*, *kaise test karein*, aur *example*. Jahan aapke `owasp-top10-poc` lab mein milta-julta endpoint hai, wo bhi diya hai.

> Sirf apne ya likhit ijazat wale system par test karo.

---

## 1. Default Credentials

**Kya hai:** bahut se apps aur devices default password ke saath aate hain (`admin/admin`). Naye user bante waqt bhi predictable password ban sakta hai (jaise `md5(username)`, ya `Password1`).

**Kaise test karein:**
- Pehle software pehchano (Information Gathering), phir uske default creds dhundho: `"[software] default password"`, CIRT.net, SecLists.
- Common try karo: `admin/admin`, `admin/password`, khaali password, serial number.
- Naye account banakar dekho: kya sabko ek hi password milta hai? Kya wo guess ho sakta hai?

**Example (aapka lab):** `/a07` mein user `salman` ka password ek jagah plaintext mein hardcoded hai. Asli app mein aise hardcoded/default creds hi ye finding banti hai.
```bash
curl -i -X POST "http://localhost:8080/a07/vuln/login?username=salman&password=P@ssw0rd1"
```

---

## 2. Weak Lock Out Mechanism

**Kya hai:** lockout brute-force rokta hai. Account 3-5 galat try ke baad lock hona chahiye. Par sirf IP-based lockout kamzor hai — attacker alag-alag IP (botnet, proxy) se bachkar nikal jaata hai (distributed brute force / credential stuffing).

**Kaise test karein:**
- Galat password baar-baar bhejo, dekho kitni baar ke baad lock hota hai.
- Check karo: lockout account-based hai ya sirf IP-based?
- Unlock kaise hota hai — kya attacker khud unlock kar sakta hai?

**Example (aapka lab):**
```bash
for i in 1 2 3 4 5 6; do curl -s -o /dev/null -w "%{http_code}\n" -X POST "http://localhost:8080/ps/serverside/authentication/secure/login?username=salman&password=wrong"; done
```
Pehle `401`, phir `429 Too many attempts`. Vuln endpoint par hamesha `401` — koi lockout nahi.

**Dhyan:** lockout ek naya risk bhi laata hai — attacker jaan-boojhkar doosron ke account galat password se lock karke **denial-of-service** kar sakta hai.

---

## 3. Bypassing Authentication Schema

**Kya hai:** login ko poori tarah skip karna, request se chhed-chhaad karke app ko ye manwa dena ki "ye user to already logged-in hai".

**Kaise test karein (3 tareeke):**
- **Parameter modification:** `?authenticated=no` ko `yes` karna, `?admin=false` ko `true`.
- **Session ID prediction:** cookie ki value linear/predictable ho to attacker valid session guess kar le.
- **SQL injection:** login query mein `' OR '1'='1` se password check bypass.
- **Forced browsing:** login ke baad ke page ka URL seedhe kholna, bina login ke.

**Example:**
```http
GET /account?authenticated=yes HTTP/1.1
Host: example.com
```
Agar ye account page de de bina login ke, to bypass mil gaya. (Aapke lab mein ye A01 broken access control se milta-julta hai — `/a01/vuln/account/2` bina login khulta hai.)

---

## 4. Vulnerable Remember Password

**Kya hai:** "Remember me" aur password manager user ko aasaani dete hain, par attack surface badhate hain. Token chori ho to bahut dinon tak access mil jaata hai.

**Kaise test karein:**
- "Remember me" cookie/token dekho: kya usme password encode karke rakha hai? Kya wo kabhi expire nahi hota?
- Auto-fill creds ko Clickjacking/CSRF se galat use kiya ja sakta hai kya?
- Token ki lifetime check karo.

**Example:** browser dev tools → Application → Storage mein dekho, kahin `rememberMe=base64(user:pass)` jaisa kuch to nahi. Aisa token chori hone par seedhe account deta hai.

---

## 5. Browser Cache Weaknesses

**Kya hai:** logout ke baad bhi browser ke cache/history mein sensitive data reh jaata hai. Back button dabane par wo dikh jaata hai (shared computer par khatarnak).

**Kaise test karein:**
- Sensitive page kholo, logout karo, **Back button** dabao — purana data dikha kya?
- Har sensitive response mein header check karo: `Cache-Control: no-store` hona chahiye.

**Example (aapka lab):** sab responses mein `Cache-Control: no-cache, no-store, ...` aata hai — yahi sahi posture hai.
```bash
curl -I -u alice:alice123 http://localhost:8080/a02/secure/config | grep -i cache
```

---

## 6. Weak Authentication Methods (weak password policy)

**Kya hai:** sirf static password kamzor hota hai, aur kabhi-kabhi uski jagah usse bhi kamzor cheez (PIN, birthdate, SSN) use hoti hai. Weak password policy brute-force aasaan kar deti hai.

**Kaise test karein (policy ke sawaal):**
- Minimum length kya hai? Complexity zaroori hai?
- Kya `Password1`, `123456` jaise common passwords set ho jaate hain?
- Username ko hi password banane se rokta hai kya?
- NIST/NCSC ab zabardasti regular password-expiry ke **khilaaf** hain — sirf breach hone par badlo.

**Example:** registration par `password=123456` try karo. Agar accept ho gaya, policy kamzor hai.

---

## 7. Weak Security Question Answer

**Kya hai:** "secret questions" (mother's maiden name, favorite color) password recovery ke liye. Ab inhe **bura practice maana jaata hai** (NIST aur OWASP ASVS dono mana karte hain), kyunki jawab OSINT/social media se mil jaate hain.

**Kaise test karein:**
- Questions ki list nikaalo (naya account ya "forgot password" se).
- Kya user apna khud ka kamzor sawaal bana sakta hai ("1+1 kya hai")?
- Kya security question MFA/email-link ki jagah le leta hai (downgrade)?
- Galat jawab par lockout hai ya unlimited guess?

**Example:** "forgot password" flow mein agar sirf "What is your favorite color?" ka jawab maang kar password reset ho jaaye, to ye finding hai — is question ka maujood hona hi report karo.

---

## 8. Weak Password Change or Reset Functionalities

**Kya hai:** password reset account mein seedha raasta deta hai, isliye ye utna hi surakshit hona chahiye jitna login. Sabse zyada bugs yahin milte hain.

**Kaise test karein:**
- Kya reset process login se kamzor hai? Kya wo MFA bypass karta hai?
- Rate limiting hai ya attacker unlimited reset-token guess kar sakta hai?
- **Email-link model:** link HTTPS par hai? Token random aur short-lived hai? Ek baar use ke baad invalid hota hai? Token `Host` header se to nahi banta (host header poisoning)?
- **New-password-email model:** purana password wapas to nahi bhejta?
- User enumeration hota hai kya (valid vs invalid email par alag jawab)?

**Example:** reset token `?token=123456` jaisa chhota/sequential ho to brute-force ho sakta hai. Token ko crypto-random aur ek-baar-use hona chahiye.

---

## 9. Weaker Authentication in Alternative Channel

**Kya hai:** main website surakshit ho, par usi account ka mobile site / partner site / staging / call-center kamzor ho sakta hai. Attacker kamzor channel se ghus jaata hai.

**Kaise test karein:**
- Doosre channels dhundho: `m.example.com`, mobile app, partner site, `staging.`, `uat.`. robots.txt, sitemap aur search engine madad karte hain.
- Ek grid banao: har channel par kaunse auth functions hain, aur kaunsa kamzor hai.
- Scope mein na ho tab bhi unka **maujood hona report karo**.

**Example:** `https://www.example.com` TLS ke saath, par `https://m.example.com` bina TLS aur kamzor reset ke saath — yahi finding hai.

---

## 10. Multi-Factor Authentication (MFA)

**Kya hai:** do alag factor zaroori. Teen tarah: *Something you know* (password), *have* (OTP, token), *are* (fingerprint). Do password maangna MFA nahi hai.

**Kaise test karein (bypass dhundho):**
- **Har login path** par MFA lagta hai kya? (main login, API, mobile, federated login, test endpoints) — ek bhi chhoota to bypass.
- Multi-step login mein pehla step (user+pass) karke, seedhe andar ke page par **force-browse** karke MFA skip ho jaata hai kya?
- Intentional bypass: `X-Forwarded-For` se "trusted IP", ya `X-Debug` header, ya breakglass account?
- MFA hatane/badalne ke liye dobara auth maangta hai? CSRF se to nahi badalta?

**Example:** login ke baad `POST /verify-otp` ko skip karke seedhe `GET /dashboard` kholo. Agar khul gaya, MFA bypass ho gaya.

---

## 11. SAML Authentication

**Kya hai:** SAML SSO ke liye XML-based standard. IdP (jaise Okta) ek **signed assertion** bhejta hai, SP (aapki app) use verify karke login karata hai. Browser ye message carry karta hai, isliye attacker chhed-chhaad kar sakta hai.

**Kaise test karein:**
- `SAMLResponse` ko base64-decode karke XML dekho (SAML-tracer / SAML Raider).
- **Signature validation test:** signature hata do / NameID badal do / apni key se re-sign karo — SP har ek reject kare.
- **XML Signature Wrapping:** signed assertion ko copy karke ek nakli assertion daal do aise ki signature to pass ho, par app nakli wali padhe.
- Conditions check: audience, validity period, replay.

**Example:** `SAMLResponse` mein `<NameID>alice</NameID>` ko `admin` karke bhejo, signature purani rakho. Agar SP `admin` maan gaya, to wo signature verify hi nahi kar raha.

---

## 12. Passkeys and WebAuthn

**Kya hai:** WebAuthn password ki jagah **public-key crypto** se login karata hai. User ka device key-pair banata hai, site public key rakhti hai; login par site random challenge bhejti hai, device use sign karta hai. Phishing se bachaav built-in hai. Kamzori ab implementation aur recovery/fallback paths mein hoti hai.

**Kaise test karein:**
- `navigator.credentials.create()` / `.get()` calls intercept karo.
- **Challenge:** har baar naya, random, session se bandha, jaldi expire — purana response replay hone par reject ho.
- **Origin / RP ID:** `clientDataJSON` mein `origin` ya `type` badal kar dekho server check karta hai ya nahi.
- **Recovery/fallback:** passkey ke saath kya kamzor password/OTP fallback hai jise attacker chun le?

**Example:** ek successful login ka response dobara bhejo (replay). Server `reject` kare — tabhi challenge handling sahi hai.

---

## 13. OpenID Connect (OIDC) Relying Party

**Kya hai:** OIDC, OAuth 2.0 ke upar identity add karta hai ("Login with Google"). Aapki app (RP) OP se mila **ID Token** verify karke local session banati hai. Galat validation = account takeover.

**Kaise test karein:**
- OIDC surface map karo: `scope=openid`, `id_token`, `/.well-known/openid-configuration`.
- **Issuer binding:** RP expected `issuer` ko pin kare; attacker-controlled metadata follow na kare.
- **ID Token validation matrix** (ek-ek claim badal kar, sab reject hone chahiye):

| Badlav | Sahi result |
|---|---|
| galat `iss` | Reject |
| galat/missing `aud` | Reject |
| expired `exp` | Reject |
| replayed/missing `nonce` | Reject |
| doosre account ka token | victim ke account mein session na bane |

- Identity `(iss, sub)` se bandhi ho, **sirf email se nahi** (attacker apna email victim jaisa karke account link kar sakta hai).

**Example:** apne test account ka ID Token lekar usme `email` victim ka kar do (agar RP email par bharosa karta hai). Agar victim ke account mein ghus gaye, to ye critical finding hai.

---

## Ye lab mein kaunse cover hain

| # | Section | Aapke lab mein |
|---|---|---|
| 1 | Default Credentials | `/a07` (plaintext salman) |
| 2 | Weak Lock Out | `/a07`, `/ps/.../authentication` (429/423) |
| 3 | Bypassing Auth Schema | milta-julta: `/a01` access control, `/a05` SQLi |
| 6 | Weak Password Methods | `/a07` (BCrypt vs plaintext) |
| 4,5,7,8,9,10,11,12,13 | Remember-me, cache, security Q, reset, alt-channel, MFA, SAML, Passkeys, OIDC | lab mein nahi — PortSwigger Academy par practice karo |

PortSwigger Academy (free) mein authentication, MFA, SAML aur OAuth/OIDC ke live labs hain: https://portswigger.net/web-security/authentication
