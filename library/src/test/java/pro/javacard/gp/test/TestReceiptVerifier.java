// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp.test;

import apdu4j.core.HexUtils;
import apdu4j.core.ResponseAPDU;
import org.testng.Assert;
import org.testng.annotations.Test;
import pro.javacard.capfile.AID;
import pro.javacard.gp.ReceiptVerifier;
import pro.javacard.gp.ReceiptVerifier.AESReceiptVerifier;
import pro.javacard.gp.ReceiptVerifier.DESReceiptVerifier;
import pro.javacard.gp.ReceiptVerifier.ReceiptVerificationException;

public class TestReceiptVerifier {
    private static final AID PKG = new AID("0102030405");
    private static final AID APP = new AID("0102030405060708");
    private static final AID SSD = new AID("D2330000007737444D");
    private static final byte[] AES_KEY = HexUtils.hex2bin("22222222222222222222222222222222");
    private static final byte[] DES_KEY = HexUtils.hex2bin("33333333333333333333333333333333");

    private static ResponseAPDU response(final String hex) {
        return new ResponseAPDU(HexUtils.hex2bin(hex));
    }

    @Test
    public void testAES() {
        final var verifier = new AESReceiptVerifier(AES_KEY);
        Assert.assertTrue(verifier.check(response("15100DAF760AC371A31164C7896129371EA9020006009000"), ReceiptVerifier.load(PKG, SSD)));
        Assert.assertTrue(verifier.check(response("15107E9B10D518D9E0BB2AAED0C3EAB2A8FB020007009000"), ReceiptVerifier.install_make_selectable(PKG, APP)));
        Assert.assertTrue(verifier.check(response("151091B63ECC83CDDDDF4AA10FB033A76C0C020008009000"), ReceiptVerifier.delete(PKG)));
        Assert.assertTrue(verifier.check(response("009000"), ReceiptVerifier.delete(PKG)));
    }

    @Test
    public void testDES() {
        final var verifier = new DESReceiptVerifier(DES_KEY);
        Assert.assertTrue(verifier.check(response("0D0886853B1E2B043BA302000C009000"), ReceiptVerifier.load(PKG, SSD)));
        Assert.assertTrue(verifier.check(response("0D0804767930A0B0BCF002000D009000"), ReceiptVerifier.install_make_selectable(PKG, APP)));
        Assert.assertTrue(verifier.check(response("0D08A5E2AFBF2DBF757502000E009000"), ReceiptVerifier.delete(PKG)));
        Assert.assertTrue(verifier.check(response("009000"), ReceiptVerifier.delete(PKG)));
    }

    @Test
    public void testWrongKey() {
        final var aes = response("151091B63ECC83CDDDDF4AA10FB033A76C0C020008009000");
        final var des = response("0D08A5E2AFBF2DBF757502000E009000");
        final var context = ReceiptVerifier.delete(PKG);
        Assert.assertThrows(ReceiptVerificationException.class, () -> new AESReceiptVerifier(DES_KEY).check(aes, context));
        Assert.assertThrows(ReceiptVerificationException.class, () -> new DESReceiptVerifier(AES_KEY).check(des, context));
        Assert.assertFalse(new AESReceiptVerifier(DES_KEY, true).check(aes, context));
        Assert.assertFalse(new DESReceiptVerifier(AES_KEY, true).check(des, context));
    }
}
