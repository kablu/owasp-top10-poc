package com.security.poc.webauthn;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/** Serves the browser demo page at /webauthn. */
@Controller
public class WebAuthnPageController {

    @GetMapping("/webauthn")
    public String page() {
        return "webauthn/lab";
    }
}
