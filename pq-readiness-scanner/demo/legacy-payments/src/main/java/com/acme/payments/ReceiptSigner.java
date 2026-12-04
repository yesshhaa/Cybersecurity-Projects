package com.acme.payments;

import java.security.*;
import javax.crypto.Cipher;

public final class ReceiptSigner {
    private final KeyPair pair;

    public ReceiptSigner() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        this.pair = kpg.generateKeyPair();
    }

    public byte[] sign(byte[] receipt) throws GeneralSecurityException {
        Signature s = Signature.getInstance("SHA1withRSA");
        s.initSign(pair.getPrivate());
        s.update(receipt);
        return s.sign();
    }

    public byte[] legacyBatchEncrypt(byte[] batch, Key key) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, key);
        return c.doFinal(batch);
    }
}
