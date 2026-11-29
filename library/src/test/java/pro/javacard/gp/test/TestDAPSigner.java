// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp.test;

import apdu4j.core.HexUtils;
import org.testng.Assert;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;
import pro.javacard.capfile.CAPFile;
import pro.javacard.gp.DAPSigner;
import pro.javacard.gp.GPCrypto;
import pro.javacard.gp.GPCurve;
import pro.javacard.gp.GPData.LFDBH;

import javax.crypto.spec.SecretKeySpec;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;

public class TestDAPSigner {

    private CAPFile cap;

    @BeforeClass
    public void setUp() throws Exception {
        try (var in = Files.newInputStream(Path.of("../tests/Empty_0102030405_8d5ac9e2_2.2.1.cap"))) {
            cap = CAPFile.fromStream(in);
        }
    }

    private static KeyPair generate(final GPCurve curve) throws GeneralSecurityException {
        final var generator = KeyPairGenerator.getInstance("EC", GPCrypto.BC);
        generator.initialize(curve.parameters());
        return generator.generateKeyPair();
    }

    @Test
    public void testSymmetric() throws Exception {
        final var aes = GPCrypto.aeskey(HexUtils.hex2bin("44444444444444444444444444444444"));
        Assert.assertEquals(HexUtils.bin2hex(DAPSigner.sign(cap, aes, LFDBH.SHA256)), "D535F12C9F1831904F1C7DDD0927C913");
        final var des3 = GPCrypto.des3key(HexUtils.hex2bin("404142434445464748494A4B4C4D4E4F"));
        Assert.assertEquals(HexUtils.bin2hex(DAPSigner.sign(cap, des3, LFDBH.SHA256)), "C266ACEE422A1DFD");
        final var other = new SecretKeySpec(new byte[16], "HmacSHA256");
        Assert.assertThrows(IllegalArgumentException.class, () -> DAPSigner.sign(cap, other, LFDBH.SHA256));
    }

    @Test
    public void testECDSA() throws Exception {
        final var dtbs = cap.getLoadFileDataHash("SHA-256");
        for (final var curve : GPCurve.values()) {
            final var pair = generate(curve);
            final var signature = DAPSigner.sign(cap, pair.getPrivate(), LFDBH.SHA256);
            Assert.assertTrue(GPCrypto.ecdsa_plain_verify((ECPublicKey) pair.getPublic(), dtbs, signature), curve.name());
        }
    }
}
