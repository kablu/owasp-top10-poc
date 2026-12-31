package com.security.poc.hybridpki;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import com.jayway.jsonpath.JsonPath;

@SpringBootTest
@AutoConfigureMockMvc
class HybridPkiWebTest {

    @Autowired
    private MockMvc mvc;

    @Test
    void pageShowsTheWholeRun() throws Exception {
        mvc.perform(get("/hybrid-pki")).andExpect(status().isOk())
                .andExpect(content().string(containsString("Forged: ML-DSA part left out")))
                .andExpect(content().string(containsString("altSignatureValue")))
                .andExpect(content().string(containsString("BEGIN CERTIFICATE REQUEST")));
        mvc.perform(post("/hybrid-pki/page/run")).andExpect(redirectedUrl("/hybrid-pki"));
    }

    @Test
    void csrToCertificateToVerification() throws Exception {
        String csr = JsonPath.read(body("/hybrid-pki/csr?type=HYBRID&name=Asha", ""), "$.pem");
        String cert = JsonPath.read(body("/hybrid-pki/csr/submit", csr), "$.certificate.pem");
        mvc.perform(post("/hybrid-pki/secure/verify").contentType("text/plain").content(cert))
                .andExpect(status().isOk()).andExpect(jsonPath("$.accepted").value(true));
    }

    @Test
    void strippedCertificateSeparatesVulnerableFromSecure() throws Exception {
        String attacks = mvc.perform(get("/hybrid-pki/attacks")).andReturn().getResponse().getContentAsString();
        String stripped = JsonPath.read(attacks, "$[2].certificate.view.pem");
        mvc.perform(post("/hybrid-pki/vuln/verify").contentType("text/plain").content(stripped))
                .andExpect(jsonPath("$.accepted").value(true));
        mvc.perform(post("/hybrid-pki/secure/verify").contentType("text/plain").content(stripped))
                .andExpect(jsonPath("$.accepted").value(false));
    }

    @Test
    void badInputIs400() throws Exception {
        mvc.perform(post("/hybrid-pki/csr/submit").contentType("text/plain").content("nonsense"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").exists());
        mvc.perform(post("/hybrid-pki/csr?type=HYBRID&name= ")).andExpect(status().isBadRequest());
    }

    private String body(String url, String content) throws Exception {
        return mvc.perform(post(url).contentType("text/plain").content(content)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
    }
}
