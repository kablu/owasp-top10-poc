# Security Target (skeleton) — eSign ESP Cryptographic Module (HSM)

> **Template only.** This is a fill-in skeleton for a Common Criteria (ISO/IEC 15408)
> **Security Target (ST)** for the cryptographic module (HSM) used by an eSign Service
> Provider (ESP). Target assurance: **EAL4 augmented (EAL4+)**, conformant to Protection
> Profile **EN 419221-5** (Cryptographic Module for Trust Services). Replace every
> `<…>` placeholder and the example text. Nothing here is a certified claim; an
> accredited evaluation lab (ITSEF) and a certification body must evaluate the real product.
>
> Standards to keep open while filling this in:
> - ISO/IEC 15408 Part 1/2/3 (Common Criteria)
> - ISO/IEC 18045 (CEM — evaluation methodology)
> - EN 419221-5 (the claimed Protection Profile)
> - CCA India: eSign API v2.1, IOG, IVG (FIPS 140-2 L2/3 crypto-module requirement)

---

## 1. ST Introduction (ASE_INT)

### 1.1 ST reference
- **ST title:** `<Product> Security Target`
- **ST version / date:** `<v0.1 / YYYY-MM-DD>`
- **Author:** `<org>`

### 1.2 TOE reference
- **TOE name:** `<e.g. ACME netHSM firmware>`
- **TOE version:** `<firmware + hardware version>`
- **Developer:** `<vendor>`

### 1.3 TOE overview
- **TOE type:** Hardware Security Module (cryptographic module for trust services).
- **Usage:** Generates and stores the eSign subscriber key pair, performs the digital
  signature for one-time certificates, and protects the private key from extraction.
- **Non-TOE hardware/software/firmware needed:** `<host server, OS, network, PKCS#11 driver>`.

### 1.4 TOE description
- **Physical scope:** `<what hardware/firmware/guidance is inside the TOE boundary>`.
- **Logical scope (security features):** key generation, key storage, signing,
  authentication of operators/administrators, access control, audit, self-tests,
  secure backup/restore, tamper response.
- **Out of scope:** `<ASP application, e-KYC flow, network transport, etc.>`

---

## 2. Conformance Claims (ASE_CCL)
- **CC version:** ISO/IEC 15408:`<edition>` (Parts 1–3).
- **CC Part 2:** `conformant / extended`.
- **CC Part 3:** `conformant`.
- **PP claim:** EN 419221-5, `<strict/demonstrable>` conformance.
- **Assurance:** **EAL4 augmented with `<AVA_VAN.5, ALC_FLR.2>`**.
- **Rationale:** `<why this PP and these augmentations fit the eSign HSM use case>`.

---

## 3. Security Problem Definition (ASE_SPD)

### 3.1 Threats
| ID | Threat |
|----|--------|
| T.KeyDisclosure | An attacker extracts or copies a subscriber private key from the TOE. |
| T.Forgery | An attacker makes the TOE sign data without proper authorisation. |
| T.Tamper | An attacker physically tampers with the TOE to bypass protections. |
| T.Malfunction | A hardware/firmware fault causes insecure operation. |
| T.UnauthAdmin | An attacker gains administrator/operator privileges. |
| `<T.…>` | `<…>` |

### 3.2 Organisational Security Policies (OSP)
| ID | Policy |
|----|--------|
| P.KeyOnHSM | Subscriber keys are generated and kept only inside a FIPS 140-2 L2/3 validated module (CCA IVG §1.13). |
| P.Audit | Security-relevant events are logged and attributable. |
| `<P.…>` | `<…>` |

### 3.3 Assumptions
| ID | Assumption |
|----|-----------|
| A.PhysicalSecurity | The TOE is operated in a physically controlled environment. |
| A.TrustedAdmin | Administrators are trained and non-hostile. |
| A.SecureHost | The host platform delivering requests to the TOE is hardened. |
| `<A.…>` | `<…>` |

---

## 4. Security Objectives (ASE_OBJ)

### 4.1 For the TOE
| ID | Objective |
|----|-----------|
| O.KeyProtection | The TOE prevents disclosure/extraction of private keys. |
| O.Authorisation | The TOE signs only after successful authorisation. |
| O.AccessControl | The TOE enforces role-based access to keys and functions. |
| O.Audit | The TOE records security-relevant events. |
| O.SelfTest | The TOE runs power-up and conditional self-tests; halts on failure. |
| O.TamperResponse | The TOE detects/responds to physical tampering. |

### 4.2 For the operational environment
| ID | Objective |
|----|-----------|
| OE.Physical | The environment provides physical protection (meets A.PhysicalSecurity). |
| OE.TrustedStaff | The organisation vets/trains administrators. |
| OE.SecureHost | The host and network are hardened. |

### 4.3 Rationale (mapping)
> Every threat/OSP/assumption must trace to at least one objective, and every objective
> back to a problem. Fill this table; the evaluator checks the coverage is complete.

| Threat / OSP / Assumption | Covered by |
|---|---|
| T.KeyDisclosure | O.KeyProtection, O.TamperResponse, OE.Physical |
| T.Forgery | O.Authorisation, O.AccessControl |
| `<…>` | `<…>` |

---

## 5. Extended Components Definition (ASE_ECD)
> Only if you use a requirement not in CC Part 2/3. EN 419221-5 defines some extended
> components (e.g. for key backup, random number generation) — restate them here.

| Extended component | Based on | Reason |
|---|---|---|
| `<FCS_RNG.1>` | `<AIS 20/31 style RNG>` | CC Part 2 has no native RNG SFR. |

---

## 6. Security Requirements (ASE_REQ)

### 6.1 Security Functional Requirements (SFRs — CC Part 2)
> Pick from the PP. Typical eSign-HSM SFRs:

| SFR | Meaning |
|-----|---------|
| FCS_CKM.1 | Cryptographic key generation (e.g. RSA-2048/3072, ECDSA P-256). |
| FCS_CKM.4 | Cryptographic key destruction (zeroisation). |
| FCS_COP.1 | Cryptographic operation (signature creation, hashing). |
| FCS_RNG.1 | Random number generation (extended). |
| FDP_ACC.1 / FDP_ACF.1 | Access control policy + functions on keys. |
| FIA_UAU.2 / FIA_UID.2 | Operator authentication and identification. |
| FMT_SMR.1 / FMT_MOF.1 | Roles and management of functions. |
| FPT_STM.1 | Reliable time stamps (for audit). |
| FPT_TST.1 | TSF self-testing. |
| FPT_PHP.3 | Resistance to physical attack (tamper response). |
| FAU_GEN.1 | Audit data generation. |
| `<…>` | `<…>` |

### 6.2 Security Assurance Requirements (SARs — EAL4+)
| Class | Components |
|-------|-----------|
| ADV (Development) | ADV_ARC.1, ADV_FSP.4, ADV_IMP.1, ADV_TDS.3 |
| AGD (Guidance) | AGD_OPE.1, AGD_PRE.1 |
| ALC (Life-cycle) | ALC_CMC.4, ALC_CMS.4, ALC_DEL.1, ALC_DVS.1, ALC_LCD.1, ALC_TAT.1, **ALC_FLR.2** (aug) |
| ASE (ST eval) | ASE_INT.1, ASE_CCL.1, ASE_SPD.1, ASE_OBJ.2, ASE_ECD.1, ASE_REQ.2, ASE_TSS.1 |
| ATE (Tests) | ATE_COV.2, ATE_DPT.1, ATE_FUN.1, ATE_IND.2 |
| AVA (Vuln) | **AVA_VAN.5** (aug; EAL4 baseline is VAN.3) |

### 6.3 SFR rationale
> Map each objective to the SFRs that meet it, and show SFR dependencies are satisfied.

| Objective | Met by SFRs |
|---|---|
| O.KeyProtection | FCS_CKM.4, FDP_ACC.1, FPT_PHP.3 |
| O.Authorisation | FIA_UAU.2, FDP_ACF.1 |
| `<…>` | `<…>` |

---

## 7. TOE Summary Specification (ASE_TSS)
> For each SFR, a short description of **how** the TOE implements it.

| Security function | Description |
|---|---|
| Key management | `<RSA/ECDSA generation inside HSM; keys never leave in plaintext; zeroisation on decommission>` |
| Signing | `<PKCS#1 v1.5 / PSS or ECDSA over the authenticated request; one-time cert per eSign spec>` |
| Authentication & roles | `<operator/admin roles, 2-person control for sensitive ops>` |
| Audit | `<what is logged, where, integrity protection>` |
| Self-test & tamper | `<power-up self-tests, tamper-evident/responsive enclosure, zeroise on tamper>` |

---

## Appendix A — Evidence checklist per assurance class (what the lab will ask for)
| Class | Deliverable you must produce |
|---|---|
| ADV | Security architecture, functional spec, TOE design, implementation representation. |
| AGD | Operational user guidance + preparative (secure install/commissioning) guide. |
| ALC | Configuration management system/records, secure development site evidence, delivery procedures, life-cycle definition, flaw-remediation process. |
| ATE | Test plan, coverage analysis, depth analysis, functional test results (for independent testing by the lab). |
| AVA | Support the lab's vulnerability analysis and penetration testing (AVA_VAN.5). |

## Appendix B — Path to certification
1. Finalise TOE boundary and claim EN 419221-5.
2. Complete this ST and all assurance evidence.
3. Engage an accredited ITSEF (India: STQC scheme; or CCRA/SOGIS lab such as BSI/NIAP).
4. Evaluation per CEM → certification body issues the certificate.
5. Product listed on the Certified Products List; deploy in the ESP per CCA IOG/IVG and eSign API v2.1.

> Easiest real-world route: buy an HSM already certified to **FIPS 140-2 L3 + CC EAL4+ (EN 419221-5)**
> rather than evaluating a module from scratch.
