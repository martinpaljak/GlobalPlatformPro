// SPDX-FileCopyrightText: 2020 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gptool;

import apdu4j.core.HexUtils;
import joptsimple.OptionException;
import org.testng.Assert;
import org.testng.annotations.Test;
import pro.javacard.gp.GPCardKeys;
import pro.javacard.gp.GPCrypto;
import pro.javacard.gp.GPSecureChannelVersion;
import pro.javacard.gp.keys.PlaintextKeys;
import pro.javacard.gptool.GPCommandLineInterface.KeyVersion;

import java.util.List;
import java.util.Optional;

import static pro.javacard.gp.GPCardKeys.KeyPurpose.*;

// Tests key parsing and derivation functionality
public class TestPlaintextKeysProvider {

    @Test
    public void testGarbage() {
        // Invalid hex should fail to parse
        try {
            HexUtils.stringToBin("404142434445464748494a4b4c4d4e4fXX");
            Assert.fail("Should have thrown exception for invalid hex");
        } catch (IllegalArgumentException e) {
            // Expected
        }
    }

    private static void parse(final String line) {
        final var args = GPCommandLineInterface.parser.parse(line.split(" "));
        args.specs().forEach(args::valuesOf);
    }

    @Test
    public void testKeyOptions() {
        final var pub = "0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";
        final var pair = "secp256r1:C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
        final var accepted = List.of("--key default", "--key emv:default", "--key-enc default --key-mac default --key-dek aes:default",
                "--lock 3des:default", "--lock-enc default --lock-mac default --lock-dek default",
                "--put-key aes:default --new-keyver 0x30", "--put-key " + pub + " --new-keyver 0x73", "--replace-key " + pair + " --new-keyver 0x73",
                "--put-public-key " + pair + " --new-keyver 0x73", "--put-private-key " + pair + " --new-keyver 0x71:0x01", "--dap-key 3des:default",
                "--dap-key " + pair, "--dm-key " + pair, "--receipt-key " + pub, "--delete-key 0x70", "--delete-key 0x70:0x01");
        accepted.forEach(TestPlaintextKeysProvider::parse);
        final var rejected = List.of("--key nothex", "--key " + pub, "--lock " + pub, "--key-ver zz",
                "--key-enc default", "--key-mac default", "--key-enc nothex --key-mac default --key-dek default",
                "--lock-enc default --lock-mac default", "--key default --key-enc default --key-mac default --key-dek default",
                "--put-key default --new-keyver 0x30", "--put-key aes:default", "--put-key aes:default --new-keyver 0x80", "--delete-key 0x70:0x80",
                "--replace-key emv:default --new-keyver 0x30",
                "--put-public-key aes:default --new-keyver 0x73", "--put-private-key " + pub + " --new-keyver 0x71", "--put-private-key " + pair,
                "--put-private-key " + pair + " --put-key " + pair + " --new-keyver 0x71", "--dap-key default", "--dap-key " + pub, "--dm-key " + pub,
                "--receipt-key default");
        for (final var line : rejected) {
            Assert.assertThrows(OptionException.class, () -> parse(line));
        }
    }

    @Test
    public void testKeyVersion() {
        Assert.assertEquals(KeyVersion.valueOf("0x01:0x13"), new KeyVersion(0x01, Optional.of(0x13)));
        Assert.assertEquals(KeyVersion.valueOf("112"), new KeyVersion(0x70, Optional.empty()));
        for (final var s : List.of("0", "0x80", "0x01:", ":0x01", "0x01:0x80", "0x01:0x01:0x01", "zz:0x01")) {
            Assert.assertThrows(IllegalArgumentException.class, () -> KeyVersion.valueOf(s));
        }
    }

    @Test
    public void testMasterKey() {
        final byte[] key = HexUtils.stringToBin("404142434445464748494a4b4c4d4e4f");
        final GPCardKeys keys = PlaintextKeys.fromMasterKey(key);
        Assert.assertNotNull(keys);
    }

    @Test
    public void testDiversificationEMV() {
        final byte[] master = HexUtils.stringToBin("404142434445464748494a4b4c4d4e4f");
        GPCardKeys keys = PlaintextKeys.fromMasterKey(master, PlaintextKeys.kdf_templates.get("emv"));
        final byte[] kdd = new byte[] { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09 };
        keys = keys.diversify(GPSecureChannelVersion.SCP.SCP02, kdd);

        Assert.assertEquals(HexUtils.hex2bin("C33013"), keys.kcv(ENC));
        Assert.assertEquals(HexUtils.hex2bin("6F4CA6"), keys.kcv(MAC));
        Assert.assertEquals(HexUtils.hex2bin("BB8179"), keys.kcv(DEK));
    }

    @Test
    public void testDiversificationVISA() {
        final byte[] master = HexUtils.stringToBin("404142434445464748494a4b4c4d4e4f");
        GPCardKeys keys = PlaintextKeys.fromMasterKey(master, PlaintextKeys.kdf_templates.get("visa2"));
        final byte[] kdd = new byte[] { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09 };
        keys = keys.diversify(GPSecureChannelVersion.SCP.SCP02, kdd);

        Assert.assertEquals(HexUtils.hex2bin("2BE598"), keys.kcv(ENC));
        Assert.assertEquals(HexUtils.hex2bin("58DA38"), keys.kcv(MAC));
        Assert.assertEquals(HexUtils.hex2bin("3C328E"), keys.kcv(DEK));
    }

    @Test
    public void testUnknownDiversification() {
        // Unknown KDF template should return null
        final var unknownKdf = PlaintextKeys.kdf_templates.get("foobar");
        Assert.assertNull(unknownKdf);
    }

    @Test
    public void testDefaultKeys() {
        final GPCardKeys keys = PlaintextKeys.defaultKey();
        Assert.assertNotNull(keys);
    }

    @Test
    public void testDefaultKeysWithDiversifier() {
        GPCardKeys keys = PlaintextKeys.fromMasterKey(PlaintextKeys.DEFAULT_KEY(), PlaintextKeys.kdf_templates.get("kdf3"));
        final byte[] kdd = new byte[] { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09 };
        keys = keys.diversify(GPSecureChannelVersion.SCP.SCP03, kdd);

        Assert.assertEquals(HexUtils.hex2bin("E79C05"), keys.kcv(ENC));
        Assert.assertEquals(HexUtils.hex2bin("D1BD77"), keys.kcv(MAC));
        Assert.assertEquals(HexUtils.hex2bin("3FDE8C"), keys.kcv(DEK));
    }

    @Test
    public void testKDF3() {
        final byte[] kdd = HexUtils.stringToBin("D9B1DE5D0362DEDCE4FB");
        final byte[] master = HexUtils.stringToBin("8C72C72CF908411653018807950D82FBAD947562F0828A0B10B8B9606ABF3BCD");

        System.out.println("Master: " + HexUtils.bin2hex(master));
        System.out.println("KDD: " + HexUtils.bin2hex(kdd));

        GPCardKeys ck = PlaintextKeys.fromMasterKey(master, PlaintextKeys.kdf_templates.get("kdf3"));
        ck = ck.diversify(GPSecureChannelVersion.SCP.SCP03, kdd);

        Assert.assertEquals(GPCrypto.kcv_aes(HexUtils.hex2bin("9AAC5D0B3601F89438A0D9D0B6B256CFB47E6462DFA5228D3420C4AC7C224781")), ck.kcv(ENC));
    }
}
