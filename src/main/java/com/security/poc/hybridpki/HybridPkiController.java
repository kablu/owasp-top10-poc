package com.security.poc.hybridpki;

import java.util.List;
import java.util.Map;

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
 * JSON API of the RSA to ML-DSA migration lab. The visual version is at {@code /hybrid-pki}.
 *
 * <pre>
 *   GET  /hybrid-pki/report                         the complete run, every step decoded
 *   POST /hybrid-pki/run                            throw everything away and run again
 *   GET  /hybrid-pki/attacks                        attack table only
 *   POST /hybrid-pki/csr?type=HYBRID&amp;name=Asha     play the user: keys + CSR
 *   POST /hybrid-pki/csr/submit      (body: PEM)    RA decision + certificate
 *   POST /hybrid-pki/inspect         (body: PEM)    decode any certificate or CSR
 *   POST /hybrid-pki/legacy/verify   (body: PEM)    old client, RSA only
 *   POST /hybrid-pki/vuln/verify     (body: PEM)    VULN: missing ML-DSA signature is accepted
 *   POST /hybrid-pki/secure/verify   (body: PEM)    SECURE: ML-DSA signature is mandatory
 * </pre>
 */
@RestController
@RequestMapping(value = "/hybrid-pki", produces = MediaType.APPLICATION_JSON_VALUE)
public class HybridPkiController {

    private final HybridPkiLab lab;

    public HybridPkiController(HybridPkiLab lab) {
        this.lab = lab;
    }

    @GetMapping("/report")
    public LabReport report() throws Exception {
        return lab.report();
    }

    @PostMapping("/run")
    public LabReport run() throws Exception {
        return lab.run();
    }

    @GetMapping("/attacks")
    public List<LabReport.Attack> attacks() throws Exception {
        return lab.report().attacks();
    }

    @PostMapping("/csr")
    public ArtifactView createCsr(@RequestParam HierarchyType type,
            @RequestParam(defaultValue = "Test User") String name) throws Exception {
        return lab.createCsr(type, name);
    }

    @PostMapping("/csr/submit")
    public ResponseEntity<HybridPkiLab.Issued> submit(@RequestBody String csrPem) throws Exception {
        HybridPkiLab.Issued issued = lab.submitCsr(csrPem);
        return issued.approved() ? ResponseEntity.ok(issued) : ResponseEntity.unprocessableEntity().body(issued);
    }

    @PostMapping("/inspect")
    public ArtifactView inspect(@RequestBody String pem) throws Exception {
        return lab.inspect(pem);
    }

    @PostMapping("/legacy/verify")
    public ChainVerifier.Result verifyOld(@RequestBody String pem) throws Exception {
        return lab.verify(ClientType.OLD, pem);
    }

    /** VULN: a certificate forged with a broken RSA key passes if the ML-DSA part is left out. */
    @PostMapping("/vuln/verify")
    public ChainVerifier.Result verifyLax(@RequestBody String pem) throws Exception {
        return lab.verify(ClientType.LAX, pem);
    }

    /** SECURE: no valid ML-DSA signature, no trust. */
    @PostMapping("/secure/verify")
    public ChainVerifier.Result verifyStrict(@RequestBody String pem) throws Exception {
        return lab.verify(ClientType.STRICT, pem);
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> badInput(IllegalArgumentException e) {
        return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
    }
}
