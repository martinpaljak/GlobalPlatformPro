// SPDX-FileCopyrightText: 2021 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp.test;

import apdu4j.core.HexUtils;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemWriter;
import org.testng.Assert;
import org.testng.annotations.Test;
import pro.javacard.gp.GPCurve;
import pro.javacard.gp.keys.PlaintextKey;
import pro.javacard.gp.keys.PlaintextKeys;

import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.RSAPrivateKeySpec;
import java.util.ArrayList;
import java.util.List;

public class TestPlaintextKey {

    @Test
    public void testPrefixesAreNotHex() {
        final var prefixes = new ArrayList<>(List.of("aes", "3des", "des3"));
        prefixes.addAll(PlaintextKeys.kdf_templates.keySet());
        for (final var names = ECNamedCurveTable.getNames(); names.hasMoreElements();) {
            final var name = (String) names.nextElement();
            if (GPCurve.forName(name).isPresent()) {
                prefixes.add(name);
            }
        }
        for (final var prefix : prefixes) {
            Assert.assertThrows(IllegalArgumentException.class, () -> HexUtils.stringToBin(prefix));
        }
    }

    @Test
    public void testBlank() {
        for (final var text : List.of("", "   ")) {
            Assert.assertThrows(IllegalArgumentException.class, () -> PlaintextKey.valueOf(text));
        }
    }

    @Test
    public void testPrivateWithoutCRT() throws Exception {
        final var crt = (RSAPrivateCrtKey) PlaintextKey.valueOf("src/test/resources/test-dap-rsa-1k.pem").getPrivate().orElseThrow();
        final var file = Files.createTempFile("gp", ".pem");
        try (var writer = new PemWriter(Files.newBufferedWriter(file))) {
            writer.writeObject(new PemObject("PRIVATE KEY",
                    KeyFactory.getInstance("RSA").generatePrivate(new RSAPrivateKeySpec(crt.getModulus(), crt.getPrivateExponent())).getEncoded()));
        }
        final var key = PlaintextKey.valueOf(file.toString());
        Files.delete(file);
        Assert.assertEquals(((RSAPrivateKey) key.getPrivate().orElseThrow()).getPrivateExponent(), crt.getPrivateExponent());
        Assert.assertTrue(key.getPublic().isEmpty());
    }
}
