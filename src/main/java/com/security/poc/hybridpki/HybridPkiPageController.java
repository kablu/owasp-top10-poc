package com.security.poc.hybridpki;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;

/** The browser view of the lab: same data as {@code GET /hybrid-pki/report}. */
@Controller
public class HybridPkiPageController {

    private final HybridPkiLab lab;

    public HybridPkiPageController(HybridPkiLab lab) {
        this.lab = lab;
    }

    @GetMapping("/hybrid-pki")
    public String page(Model model) throws Exception {
        model.addAttribute("report", lab.report());
        model.addAttribute("clients", ClientType.values());
        return "hybridpki/lab";
    }

    @PostMapping("/hybrid-pki/page/run")
    public String runAgain() throws Exception {
        lab.run();
        return "redirect:/hybrid-pki";
    }
}
