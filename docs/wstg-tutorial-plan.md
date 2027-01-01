# OWASP WSTG tutorial plan

**Goal:** ek web app ko OWASP Web Security Testing Guide (WSTG) ke hisaab se test karke pentest report likh pana.

- **Level:** Java/Spring aata hai, pentesting mein naye ho
- **Time:** 4 hafte, hafte mein 5 ghante (andaza)
- **Lab:** yahi repo. Test sirf apne `localhost:8080` par karo. Kisi aur ke system par likhit ijazat ke bina test mat karo.
- **WSTG version:** 4.2 (stable). OWASP 5.0 bana raha hai, tab chapter numbers badal sakte hain.

Har module ka tareeka: WSTG chapter padho, `vuln` endpoint par attack karo, wahi attack `secure` endpoint par dohrao, phir finding likho.

## Overview

| Hafta | Module | WSTG | Lab | Time |
|---|---|---|---|---|
| 1 | 1. Information Gathering | [4.1](https://github.com/OWASP/wstg/blob/v4.2/document/4-Web_Application_Security_Testing/01-Information_Gathering/README.md) | `/` | 2.5 h |
| 1 | 2. Configuration aur Error Handling | [4.2](https://github.com/OWASP/wstg/blob/v4.2/document/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/README.md), [4.8](https://github.com/OWASP/wstg/blob/v4.2/document/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/README.md) | `/a02`, `/a10`, `/roadmap/actuator`, `/roadmap/dast` | 2.5 h |
| 2 | 3. Identity aur Authentication | [4.3](https://github.com/OWASP/wstg/blob/v4.2/document/4-Web_Application_Security_Testing/03-Identity_Management_Testing/README.md), [4.4](https://github.com/OWASP/wstg/blob/v4.2/document/4-Web_Application_Security_Testing/04-Authentication_Testing/README.md) | `/a07`, `/ps/serverside/authentication` | 2.5 h |
| 2 | 4. Authorization aur Session | [4.5](https://github.com/OWASP/wstg/blob/v4.2/document/4-Web_Application_Security_Testing/05-Authorization_Testing/README.md), [4.6](https://github.com/OWASP/wstg/blob/v4.2/document/4-Web_Application_Security_Testing/06-Session_Management_Testing/README.md) | `/a01`, `/roadmap/session` | 2.5 h |
| 3 | 5. Input Validation: server side | [4.7](https://github.com/OWASP/wstg/blob/v4.2/document/4-Web_Application_Security_Testing/07-Input_Validation_Testing/README.md) | `/a05`, `/ps/serverside` | 3 h |
| 3 | 6. XSS aur Client-side | [4.7](https://github.com/OWASP/wstg/blob/v4.2/document/4-Web_Application_Security_Testing/07-Input_Validation_Testing/README.md) (4.7.1, 4.7.2), [4.11](https://github.com/OWASP/wstg/blob/v4.2/document/4-Web_Application_Security_Testing/11-Client-side_Testing/README.md) | `/clientside`, `/ps/clientside` | 2 h |
| 4 | 7. Cryptography aur Business Logic | [4.9](https://github.com/OWASP/wstg/blob/v4.2/document/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/README.md), [4.10](https://github.com/OWASP/wstg/blob/v4.2/document/4-Web_Application_Security_Testing/10-Business_Logic_Testing/README.md) | `/a04`, `/a06`, `/hybrid-pki` | 2 h |
| 4 | 8. Final project: report | sab | poora app | 3 h |

## Setup

```bash
./gradlew bootRun
```

- Burp Suite Community install karo aur browser ka traffic uske proxy se guzaro.
- Demo users: `alice/alice123`, `bob/bob123`, `admin/admin123`.

## Module 1: Information Gathering

**Outcome:** app ke saare entry points ki list bana sakoge.

```bash
curl http://localhost:8080/
```

- **Practice:** 15 endpoints ki table banao: method, parameter, login chahiye ya nahi, kya risk ho sakta hai.
- **Checkpoint:** entry point kya hota hai?

## Module 2: Configuration aur Error Handling

**Outcome:** galat configuration aur jaankari leak karne wale errors pakad sakoge.

```bash
curl -i http://localhost:8080/a02/vuln/config
```
```bash
curl -i -u alice:alice123 http://localhost:8080/a02/secure/config
```
```bash
curl -i "http://localhost:8080/a10/vuln/divide?a=1&b=0"
```
```bash
curl -i -u alice:alice123 "http://localhost:8080/a10/secure/divide?a=1&b=0"
```

- **Practice:** vuln aur secure jawab ke body aur headers compare karo.
- **Checkpoint:** stack trace se attacker ko kya milta hai?

## Module 3: Identity aur Authentication

**Outcome:** kamzor login, lockout aur username enumeration test kar sakoge.

```bash
for i in 1 2 3 4 5 6 7; do curl -s -o /dev/null -w "%{http_code}\n" -X POST "http://localhost:8080/a07/vuln/login?username=alice&password=wrong"; done
```
```bash
for i in 1 2 3 4 5 6 7; do curl -s -o /dev/null -w "%{http_code}\n" -X POST "http://localhost:8080/a07/secure/login?username=alice&password=wrong"; done
```

- **Practice:** dekho lockout kahan lagta hai aur status code kab badalta hai. Phir galat username bhej kar jawab compare karo.
- **Checkpoint:** username enumeration kaise pakdoge?

## Module 4: Authorization aur Session

**Outcome:** IDOR, privilege escalation aur session ki kamzoriyan test kar sakoge.

```bash
curl "http://localhost:8080/a01/vuln/account/2"
```
```bash
curl -i -u alice:alice123 "http://localhost:8080/a01/secure/account/2"
```
```bash
curl -i http://localhost:8080/roadmap/session/vuln/set-cookie
```
```bash
curl -i http://localhost:8080/roadmap/session/secure/set-cookie
```

- **Practice:** pehla command bob ka data deta hai, doosra `403`. Phir dono cookies ke `HttpOnly`, `Secure` aur `SameSite` compare karo.
- **Checkpoint:** IDOR aur privilege escalation mein kya fark hai?

## Module 5: Input Validation (server side)

**Outcome:** injection wali kamzoriyan dhoondh aur sabit kar sakoge.

```bash
curl -G http://localhost:8080/a05/vuln/search --data-urlencode "username=' OR '1'='1"
```
```bash
curl -G -u alice:alice123 http://localhost:8080/a05/secure/search --data-urlencode "username=' OR '1'='1"
```

- **Practice:** iske baad `/ps/serverside` ke `commandinjection`, `ssrf`, `pathtraversal` aur `xxe` karo.
- **Checkpoint:** parameterized query SQL injection ko kaise rokti hai?

## Module 6: XSS aur Client-side

**Outcome:** reflected aur stored XSS, CSRF, CORS aur clickjacking test kar sakoge.

```bash
curl -G http://localhost:8080/clientside/vuln/greet --data-urlencode "name=<script>alert(1)</script>"
```
```bash
curl -G http://localhost:8080/clientside/secure/greet --data-urlencode "name=<script>alert(1)</script>"
```

- **Practice:** wahi payload browser mein chalao, phir `/clientside/vuln/comments` par stored XSS aur `/clientside/vuln/change-email` par CSRF karo.
- **Checkpoint:** reflected, stored aur DOM XSS mein kya fark hai?

## Module 7: Cryptography aur Business Logic

**Outcome:** kamzor crypto aur aisi logic galtiyan pakad sakoge jo scanner nahi pakadta.

```bash
for i in 1 2 3; do curl -s -X POST "http://localhost:8080/a06/vuln/redeem?code=COUPON"; echo; done
```
```bash
for i in 1 2 3; do curl -s -u alice:alice123 -X POST "http://localhost:8080/a06/secure/redeem?code=COUPON"; echo; done
```
```bash
curl -X POST "http://localhost:8080/a04/vuln/store?data=secret"
```

- **Practice:** upar ek hi coupon teen baar chala kar farq dekho. Phir `http://localhost:8080/hybrid-pki` kholo aur "ML-DSA part left out" wala attack samjho.
- **Checkpoint:** scanner business logic ki galti kyun nahi pakad pata?

## Module 8: Final project

Sirf `localhost:8080` ka pentest karo aur **5 findings** ki report likho. Har finding ka format:

```text
Title      :
WSTG ID    : jaise WSTG-v42-ATHZ-04 (IDOR)
Severity   : Critical / High / Medium / Low
Endpoint   :
Steps      : request aur response ke saath
Saboot     : screenshot
Asar       : attacker kya kar sakta hai
Fix        :
Retest     : secure endpoint par wahi attack, aur uska result
```

**Finish line:** koi doosra insaan sirf report padhkar har finding dohra sake.

## Progress

- [ ] Module 1: Information Gathering
- [ ] Module 2: Configuration aur Error Handling
- [ ] Module 3: Identity aur Authentication
- [ ] Module 4: Authorization aur Session
- [ ] Module 5: Input Validation
- [ ] Module 6: XSS aur Client-side
- [ ] Module 7: Cryptography aur Business Logic
- [ ] Module 8: Final report

## Notes

- **Plan mein nahi hai:** cloud storage, subdomain takeover aur TLS testing, kyunki localhost lab mein ye theek se test nahi hote.
- **Extra practice:** [PortSwigger Web Security Academy](https://portswigger.net/web-security/learning-path) (free).
