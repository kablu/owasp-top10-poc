package com.security.poc.hybridpki;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;

/** The user's side: turns the user's key pair(s) into a PKCS#10 request. */
final class CsrFactory {

    private CsrFactory() {
    }

    static PKCS10CertificationRequest create(String commonName, KeyBundle keys) throws Exception {
        // addRDN escapes the value, so a name like "a,CN=admin" stays one plain CN.
        X500Name subject = new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.O, "PKI Lab").addRDN(BCStyle.CN, commonName).build();
        PKCS10CertificationRequestBuilder builder = new PKCS10CertificationRequestBuilder(
                subject, CryptoSupport.info(keys.primary().getPublic()));
        ContentSigner primary = CryptoSupport.signer(keys.primary().getPrivate());
        if (keys.alternative() == null) {
            return builder.build(primary);
        }
        // Signed by both private keys: the user proves possession of each one.
        return builder.build(primary, CryptoSupport.info(keys.alternative().getPublic()),
                CryptoSupport.signer(keys.alternative().getPrivate()));
    }
}
