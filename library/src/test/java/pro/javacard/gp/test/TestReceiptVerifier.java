// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp.test;

import apdu4j.core.HexUtils;
import apdu4j.core.ResponseAPDU;
import org.testng.Assert;
import org.testng.annotations.Test;
import pro.javacard.capfile.AID;
import pro.javacard.gp.GPCrypto;
import pro.javacard.gp.GPCurve;
import pro.javacard.gp.GPDataException;
import pro.javacard.gp.GPUtils;
import pro.javacard.gp.Receipt;
import pro.javacard.gp.ReceiptVerifier;
import pro.javacard.gp.ReceiptVerifier.AESReceiptVerifier;
import pro.javacard.gp.ReceiptVerifier.DESReceiptVerifier;
import pro.javacard.gp.ReceiptVerifier.ECReceiptVerifier;
import pro.javacard.gp.ReceiptVerifier.RSAReceiptVerifier;
import pro.javacard.gp.keys.PlaintextKey;
import pro.javacard.tlv.LV;

import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Map;

public class TestReceiptVerifier {
    private static final AID PKG = new AID("0102030405");
    private static final AID APP = new AID("0102030405060708");
    private static final AID SSD = new AID("D2330000007737444D");
    private static final byte[] AES_KEY = HexUtils.hex2bin("22222222222222222222222222222222");
    private static final byte[] DES_KEY = HexUtils.hex2bin("33333333333333333333333333333333");
    private static final byte[] COUNTER = HexUtils.hex2bin("0001");

    private static Receipt receipt(final String hex, final byte[] context) {
        return new Receipt(new ResponseAPDU(HexUtils.hex2bin(hex)), context);
    }

    private static void check(final ReceiptVerifier verifier, final byte[] signature) {
        final var confirmation = LV.encode(signature, COUNTER, null);
        final var hex = HexUtils.bin2hex(LV.encode(confirmation)) + "9000";
        Assert.assertTrue(verifier.verify(receipt(hex, ReceiptVerifier.delete(PKG))));
        Assert.assertFalse(verifier.verify(receipt(hex, ReceiptVerifier.delete(APP))));
        Assert.assertFalse(verifier.verify(receipt("009000", ReceiptVerifier.delete(PKG))));
        final var shorter = LV.encode(Arrays.copyOf(signature, signature.length - 1), COUNTER, null);
        Assert.assertFalse(verifier.verify(receipt(HexUtils.bin2hex(LV.encode(shorter)) + "9000", ReceiptVerifier.delete(PKG))));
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
    public void testRSAAndEC() throws Exception {
        final var data = GPUtils.concatenate(LV.encode(COUNTER, null), ReceiptVerifier.delete(PKG));
        for (final var bits : new int[] { 1024, 1536, 2048 }) {
            final var gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(bits);
            final var pair = gen.generateKeyPair();
            check(new RSAReceiptVerifier((RSAPublicKey) pair.getPublic()), GPCrypto.rsa_sign((RSAPrivateKey) pair.getPrivate(), data));
        }
        for (final var curve : GPCurve.values()) {
            final var gen = KeyPairGenerator.getInstance("EC", GPCrypto.BC);
            gen.initialize(curve.parameters());
            final var pair = gen.generateKeyPair();
            check(new ECReceiptVerifier((ECPublicKey) pair.getPublic(), false), GPCrypto.ecdsa_plain(pair.getPrivate(), data));
        }
    }

    @Test
    public void testRSAFromCard() throws Exception {
        final var receipts = Map.of("/test-dap-rsa-1k-pub.pem",
                "81868180809E2B372D0ADEE86E28CE035F22EF9110149EFA96DE91573D9D71EF7B91175580082BBA78C72D2968E0DEB6495D2CA5C09B49FF6A068B5A2D4ECAFF249D75F4C8B230DD6EFAE2BCB227B9B5ED112E02953B0A61124164F8AD9E60D702064C5776CF55DCD2F59A5F6F39B1445C8ECD45A2B4E783558B98AFC57938B7175E3EE802000100",
                "/test-dap-rsa-2k.pem",
                "82010782010029CD4F187936521DF8CF50716B9788382925A004480CE17DB0D4C6AF0A284DEEFE7121B7EDC94BD2F6FFF6F282DDBC96F1F58E44A56E771B463253D788724068268C8FAB8118833C93AA608612737CDF39E402475DB1AEE38256323C6B4150165DBD79642C5E2C5B41E34197222209BE62F57741E333FB25FA9D9AC0BF8D57DC707B8E9FB31C3C50D25F8D891942C850669955BCCFD238DE50D50F121E130A28068B416023FB26847658A70D61424A5DE53AC456D0A8B22970B51A453A5874F930A66A951A3A3E9D7928AC0DA3952A46B9C48B5B3483EE1E15891A1ADCD6D9D81C5D8C8FCC728A924FD455F67592834B0DCC0ADD8EC0385819D51EC370F36EF902000100");
        for (final var e : receipts.entrySet()) {
            final var pem = Path.of(getClass().getResource(e.getKey()).toURI()).toString();
            final var verifier = new RSAReceiptVerifier((RSAPublicKey) PlaintextKey.valueOf(pem).getPublic()
                    .orElseThrow(() -> new AssertionError("No public key")));
            Assert.assertTrue(verifier.verify(receipt(e.getValue() + "9000", ReceiptVerifier.delete(PKG))));
            Assert.assertFalse(verifier.verify(receipt(e.getValue() + "9000", ReceiptVerifier.delete(APP))));
        }
    }

    @Test
    public void testECFromCard() throws Exception {
        try (var pem = getClass().getResourceAsStream("/test-dap-p256-pub.pem")) {
            final var key = (ECPublicKey) GPCrypto.pem2PublicKey(pem);
            final var verifier = new ECReceiptVerifier(key, false);
            final var load = receipt(
                    "4540CB82EC97BF61E30ACF5C0C054B3C891D83DD3B5C1A460B26F4247347E474C2E5AC06AD7338B7526A088D90FF90D94BC1C47F344F71CEFFEDDAC4AD1F3514F1E4020000009000",
                    ReceiptVerifier.load(PKG, new AID("D233000000444D3031")));
            Assert.assertTrue(verifier.verify(load));
            final var stripped = receipt(
                    "443FFA104ED6876378B8FE5AECC16498A8BDD03F0B08F664BE9500762B24C1BAA21A3B1466D225DC45167ABECC4F922CEBEF07E6F337C8B0F48D0BD6ED6F19D0A5020001009000",
                    ReceiptVerifier.delete(PKG));
            // Lenient verification of receipts from SmartCafe Expert 7 with a stripped leading zero
            Assert.assertEquals(stripped.signature().length, 63);
            Assert.assertTrue(verifier.verify(stripped));
            Assert.assertTrue(verifier.verify(receipt(
                    "443F653BFA63092FC5716BFBA286E07227C4CDEEC8978F346B313FFC0A507A6A5EC333EB409E0A11F6A132C5D6352A8BD2F264EC2458197FE8BAB09F6B60E8E6BB020034009000",
                    ReceiptVerifier.load(PKG, new AID("D233000000444D3031")))));
            Assert.assertFalse(GPCrypto.ecdsa_plain_verify(key, stripped.data(), new byte[64]));
            Assert.assertFalse(new ECReceiptVerifier(key, true).verify(stripped));
            Assert.assertFalse(GPCrypto.ecdsa_plain_verify(key, ReceiptVerifier.delete(APP), stripped.signature(), false));
        }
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
