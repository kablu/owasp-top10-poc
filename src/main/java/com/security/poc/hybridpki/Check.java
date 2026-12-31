package com.security.poc.hybridpki;

/** One rule that was evaluated, its outcome, and what was actually seen. */
public record Check(String rule, boolean passed, String detail) {

    static Check pass(String rule, String detail) {
        return new Check(rule, true, detail);
    }

    static Check fail(String rule, String detail) {
        return new Check(rule, false, detail);
    }
}
