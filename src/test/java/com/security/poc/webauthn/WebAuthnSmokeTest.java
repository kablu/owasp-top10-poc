package com.security.poc.webauthn;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;

/**
 * Smoke tests for the WebAuthn ceremony endpoints. A full registration/assertion needs a real
 * authenticator, so that path is exercised end-to-end with a Chrome virtual authenticator in
 * docs/webauthn-demo.md; here we check wiring, the options the spec requires, and error handling.
 */
@SpringBootTest
@AutoConfigureMockMvc
class WebAuthnSmokeTest {

    @Autowired
    MockMvc mvc;

    @Test
    void registrationStart_returnsCreationOptionsWithChallengeAndRpId() throws Exception {
        mvc.perform(post("/webauthn/register/start").param("username", "asha"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicKey.challenge").isNotEmpty())
                .andExpect(jsonPath("$.publicKey.rp.id").value("localhost"))
                .andExpect(jsonPath("$.publicKey.user.name").value("asha"))
                .andExpect(jsonPath("$.publicKey.pubKeyCredParams").isArray());
    }

    @Test
    void secureLoginStart_issuesAFreshChallenge() throws Exception {
        // The assertion ceremony starts with a server-generated challenge. A user with no
        // passkey still gets options (empty allowCredentials); the later finish is what fails.
        mvc.perform(post("/webauthn/secure/login/start").param("username", "nobody-" + System.nanoTime()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicKey.challenge").isNotEmpty())
                .andExpect(jsonPath("$.publicKey.rpId").value("localhost"));
    }

    @Test
    void finishWithoutStart_isRejected() throws Exception {
        mvc.perform(post("/webauthn/secure/login/finish").param("username", "ghost")
                        .contentType("application/json").content("{}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void username_isRequired() throws Exception {
        mvc.perform(post("/webauthn/register/start").param("username", "  "))
                .andExpect(status().isBadRequest());
    }

    @Test
    void credentialsList_isJsonArray() throws Exception {
        mvc.perform(get("/webauthn/credentials").param("username", "asha"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith("application/json"));
    }
}
