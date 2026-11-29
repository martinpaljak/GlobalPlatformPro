// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp.test;

import apdu4j.core.HexUtils;
import apdu4j.core.ResponseAPDU;
import org.testng.Assert;
import org.testng.annotations.Test;
import pro.javacard.capfile.AID;
import pro.javacard.gp.GPDataException;
import pro.javacard.gp.Receipt;
import pro.javacard.gp.ReceiptVerifier;
import pro.javacard.gp.ReceiptVerifier.AESReceiptVerifier;
import pro.javacard.gp.ReceiptVerifier.DESReceiptVerifier;

public class TestReceiptVerifier {
    private static final AID PKG = new AID("0102030405");
    private static final AID APP = new AID("0102030405060708");
    private static final AID SSD = new AID("D2330000007737444D");
    private static final byte[] AES_KEY = HexUtils.hex2bin("22222222222222222222222222222222");
    private static final byte[] DES_KEY = HexUtils.hex2bin("33333333333333333333333333333333");

    private static Receipt receipt(final String hex, final byte[] context) {
        return new Receipt(new ResponseAPDU(HexUtils.hex2bin(hex)), context);
    }

    @Test
    public void testAES() {
        final var verifier = new AESReceiptVerifier(AES_KEY);
        Assert.assertTrue(verifier.verify(receipt("15100DAF760AC371A31164C7896129371EA9020006009000", ReceiptVerifier.load(PKG, SSD))));
        Assert.assertTrue(verifier.verify(receipt("15107E9B10D518D9E0BB2AAED0C3EAB2A8FB020007009000", ReceiptVerifier.install_make_selectable(PKG, APP))));
        final var delete = receipt("151091B63ECC83CDDDDF4AA10FB033A76C0C020008009000", ReceiptVerifier.delete(PKG));
        Assert.assertTrue(verifier.verify(delete));
        Assert.assertFalse(new AESReceiptVerifier(DES_KEY).verify(delete));
    }

    @Test
    public void testDES() {
        final var verifier = new DESReceiptVerifier(DES_KEY);
        Assert.assertTrue(verifier.verify(receipt("0D0886853B1E2B043BA302000C009000", ReceiptVerifier.load(PKG, SSD))));
        Assert.assertTrue(verifier.verify(receipt("0D0804767930A0B0BCF002000D009000", ReceiptVerifier.install_make_selectable(PKG, APP))));
        final var delete = receipt("0D08A5E2AFBF2DBF757502000E009000", ReceiptVerifier.delete(PKG));
        Assert.assertTrue(verifier.verify(delete));
        Assert.assertFalse(new DESReceiptVerifier(AES_KEY).verify(delete));
    }

    @Test
    public void testPresence() {
        Assert.assertTrue(receipt("0D08A5E2AFBF2DBF757502000E009000", new byte[0]).isPresent());
        Assert.assertFalse(receipt("009000", new byte[0]).isPresent());
        Assert.assertFalse(receipt("9000", new byte[0]).isPresent());
        final var broken = receipt("0D08A5E29000", new byte[0]);
        Assert.assertThrows(GPDataException.class, broken::signature);
    }
}
