// SPDX-FileCopyrightText: 2020 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp.test;

import apdu4j.core.CommandAPDU;
import apdu4j.core.HexUtils;
import org.testng.Assert;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;
import pro.javacard.gp.DMTokenizer;
import pro.javacard.gp.GPCrypto;

import javax.crypto.spec.SecretKeySpec;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.util.Arrays;

import static pro.javacard.gp.GPSession.*;

public class TestDMTokenizer {

    private RSAPrivateKey key;

    @BeforeClass
    public void setUp() throws Exception {
        try (var fin = getClass().getResourceAsStream("/test-dm-rsa-1k.pem")) {
            key = (RSAPrivateKey) GPCrypto.pem2PrivateKey(fin);
        }
    }

    @Test
    public void testTokenizeDelete() {
        var c = new CommandAPDU(CLA_GP, INS_DELETE, 0x02, 0x00, new byte[] { 0 });
        final DMTokenizer t = DMTokenizer.forPrivateKey(key);
        c = t.tokenize(c);
        Assert.assertEquals(c.getData().length, 132);
        Assert.assertEquals(c.getData()[1] & 0xFF, 0x9E);
    }

    @Test
    public void testAESTokenizeInstall() {
        // AES-128 key
        final var aesKey = new SecretKeySpec(HexUtils.hex2bin("404142434445464748494A4B4C4D4E4F"), "AES");
        var c = new CommandAPDU(CLA_GP, INS_INSTALL, 0x02, 0x00, new byte[] { 0 });
        final DMTokenizer t = DMTokenizer.forAESKey(aesKey);
        c = t.tokenize(c);
        // 1 byte original data + 1 byte token length + 16 byte CMAC = 18
        Assert.assertEquals(c.getData().length, 18);
        // Token length should be 16 (full AES CMAC per GP 2.3.1 C.4)
        Assert.assertEquals(c.getData()[1] & 0xFF, 16);
    }

    @Test
    public void testAESTokenizeDelete() {
        final var aesKey = new SecretKeySpec(HexUtils.hex2bin("404142434445464748494A4B4C4D4E4F"), "AES");
        var c = new CommandAPDU(CLA_GP, INS_DELETE, 0x02, 0x00, new byte[] { 0 });
        final DMTokenizer t = DMTokenizer.forAESKey(aesKey);
        c = t.tokenize(c);
        // 1 byte original data + tag 0x9E + 1 byte length + 16 byte CMAC = 19
        Assert.assertEquals(c.getData().length, 19);
        Assert.assertEquals(c.getData()[1] & 0xFF, 0x9E);
        Assert.assertEquals(c.getData()[2] & 0xFF, 16);
    }

    @Test
    public void testAESTokenDeterministic() {
        // Same key and APDU should produce the same token
        final var aesKey = new SecretKeySpec(HexUtils.hex2bin("404142434445464748494A4B4C4D4E4F"), "AES");
        final var apdu = new CommandAPDU(CLA_GP, INS_INSTALL, 0x02, 0x00, new byte[] { 0 });
        final var t1 = DMTokenizer.forAESKey(aesKey);
        final var t2 = DMTokenizer.forAESKey(aesKey);
        final var c1 = t1.tokenize(apdu);
        final var c2 = t2.tokenize(apdu);
        Assert.assertEquals(c1.getData(), c2.getData());
    }

    @Test
    public void testAESCmacRoundtrip() throws Exception {
        final var keyBytes = HexUtils.hex2bin("404142434445464748494A4B4C4D4E4F");
        final var key = new SecretKeySpec(keyBytes, "AES");
        final var data = HexUtils.hex2bin("0102030405060708");
        final byte[] fromBytes = GPCrypto.aes_cmac(keyBytes, data, 128);
        final byte[] fromKey = GPCrypto.aes_cmac(key, data, 128);
        Assert.assertEquals(fromKey, fromBytes);
    }

    @Test
    public void testDESAndECTokens() throws Exception {
        final var install = HexUtils.hex2bin("05010203040509D233000000444D3031208D5AC9E226E3F0A89457FB078470A9378DAED8B96BA6CBE839513CDF08D27A3800");
        final var load = new CommandAPDU(CLA_GP, INS_INSTALL, 0x02, 0x00, install, 256);
        final var delete = new CommandAPDU(CLA_GP, INS_DELETE, 0x00, 0x00, HexUtils.hex2bin("4F050102030405"), 256);

        final var des = DMTokenizer.forDESKey(new SecretKeySpec(HexUtils.hex2bin("404142434445464748494A4B4C4D4E4F"), "DESede"));
        Assert.assertEquals(HexUtils.bin2hex(des.tokenize(load).getData()), HexUtils.bin2hex(install) + "08511E0339972F11F2");
        Assert.assertEquals(HexUtils.bin2hex(des.tokenize(delete).getData()), "4F0501020304059E08CF2A375AEFC6A9FA");
        Assert.assertEquals(des.tokenize(load).getNe(), 256);

        try (var priv = getClass().getResourceAsStream("/test-dap-p256-priv.pem"); var pub = getClass().getResourceAsStream("/test-dap-p256-pub.pem")) {
            final var data = DMTokenizer.forECKey((ECPrivateKey) GPCrypto.pem2PrivateKey(priv)).tokenize(load).getData();
            Assert.assertEquals(data[install.length], 64);
            final var dtbs = HexUtils.hex2bin("0200%02X".formatted(install.length) + HexUtils.bin2hex(install));
            final var token = Arrays.copyOfRange(data, install.length + 1, data.length);
            Assert.assertTrue(GPCrypto.ecdsa_plain_verify((ECPublicKey) GPCrypto.pem2PublicKey(pub), dtbs, token));
        }
    }

    @Test
    public void testNullToken() {
        var c = new CommandAPDU(CLA_GP, INS_INSTALL, 0x02, 0x00, new byte[] { 0 });
        final DMTokenizer t = DMTokenizer.none();
        c = t.tokenize(c);
        Assert.assertEquals(c.getData(), new byte[] { 0, 0 });
    }
}
