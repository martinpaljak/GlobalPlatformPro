// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp.test;

import apdu4j.core.HexBytes;
import apdu4j.core.HexUtils;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import org.testng.Assert;
import pro.javacard.gp.GPCardKeys.KeyPurpose;
import pro.javacard.gp.GPCurve;
import pro.javacard.gp.GPSecureChannelVersion.SCP;
import pro.javacard.gp.keys.PlaintextKey;
import pro.javacard.gp.keys.PlaintextKey.Diversified;
import pro.javacard.gp.keys.PlaintextKey.Verbatim;
import pro.javacard.gp.keys.PlaintextKey.Secret;
import pro.javacard.gp.keys.PlaintextKeys;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

public class PlaintextKeySteps {
    private final Map<String, String> environment = new HashMap<>();
    private final Map<String, PlaintextKey> components = new HashMap<>();
    private SCP scp;
    private byte[] kdd;
    private PlaintextKey key;
    private Key used;
    private IllegalArgumentException failure;
    private Path file;

    @Given("a key file named {string}")
    public void aKeyFileNamed(final String name) throws IOException {
        file = Files.copy(Path.of("src/test/resources/test-dap-p256-priv.pem"), Path.of(name));
    }

    @After
    public void deleteFile() throws IOException {
        if (file != null) {
            Files.delete(file);
        }
    }

    @When("input is {string}")
    public void inputIs(final String input) {
        attempt(() -> key = PlaintextKey.valueOf(input));
    }

    @When("it is typed as {word}")
    public void itIsTypedAs(final String type) {
        final var parsed = key();
        attempt(() -> key = parsed.as(type));
    }

    @When("it is typed by its length")
    public void itIsTyped() {
        final var parsed = key();
        attempt(() -> key = parsed.typed());
    }

    @When("it is used as {word}")
    public void itIsUsedAs(final String use) {
        final var parsed = key();
        attempt(() -> used = switch (use) {
            case "public" -> parsed.publicKey();
            case "private" -> parsed.privateKey();
            case "secret-or-public" -> parsed.secretOrPublic();
            case "secret-or-private" -> parsed.secretOrPrivate();
            default -> throw new AssertionError("Unknown use: " + use);
        });
    }

    @Then("used algorithm is {word}")
    public void usedAlgorithmIs(final String algorithm) {
        Assert.assertEquals(used().getAlgorithm(), algorithm);
    }

    @Then("used kind is {word}")
    public void usedKindIs(final String kind) {
        Assert.assertEquals(used() instanceof PublicKey ? "public" : used() instanceof PrivateKey ? "private" : "secret", kind);
    }

    @Given("environment {word} is {string}")
    public void environmentIs(final String name, final String value) {
        environment.put(name, value);
    }

    @Given("{word} key is {string}")
    public void componentIs(final String purpose, final String value) {
        components.put(purpose, PlaintextKey.valueOf(value));
    }

    @Given("SCP is {word}")
    public void scpIs(final String version) {
        scp = SCP.valueOf(version);
    }

    @Given("KDD is {word}")
    public void kddIs(final String hex) {
        kdd = HexUtils.hex2bin(hex);
    }

    @Then("card keys are rejected")
    public void cardKeysRejected() {
        Assert.assertThrows(IllegalArgumentException.class, this::cardKeys);
    }

    @Then("card key version is {int}")
    public void cardKeyVersionIs(final int version) {
        Assert.assertEquals(cardKeys().getKeyInfo().getVersion(), version);
    }

    @Then("card key protocol is {word}")
    public void cardKeyProtocolIs(final String protocol) {
        Assert.assertEquals(cardKeys().scpFor(scp), SCP.valueOf(protocol));
    }

    @Then("{word} KCV is {word}")
    public void kcvIs(final String purpose, final String kcv) {
        Assert.assertEquals(HexUtils.bin2hex(cardKeys().diversify(scp, kdd).kcv(KeyPurpose.valueOf(purpose))), kcv);
    }

    private void attempt(final Runnable action) {
        failure = null;
        try {
            action.run();
        } catch (final IllegalArgumentException e) {
            failure = e;
        }
    }

    @Then("it is rejected")
    public void itIsRejected() {
        Assert.assertNotNull(failure, "Accepted an invalid input");
    }

    @Then("kind is {word}")
    public void kindIs(final String kind) {
        final var name = key().getClass().getSimpleName().toLowerCase(Locale.ROOT);
        Assert.assertEquals("private".equals(name) && key().getPublic().isPresent() ? "pair" : name, kind);
    }

    @Then("the master key is set for {word} diversification")
    public void kdfIs(final String kdf) {
        Assert.assertEquals(PlaintextKeys.kdf(((Diversified) key()).template()), kdf);
    }

    @Then("key type is {word}")
    public void keyTypeIs(final String type) {
        Assert.assertEquals(key().algorithm(), type);
    }

    @Then("key value is {word}")
    public void keyValueIs(final String hex) {
        Assert.assertEquals(material() instanceof Verbatim p ? p.value() : ((Secret) material()).secret(), new HexBytes(hex));
    }

    @Then("EC public key is {word}")
    public void ecPublicKeyIs(final String hex) {
        final var pub = (ECPublicKey) publicKey();
        Assert.assertEquals(GPCurve.of(pub).encodePoint(pub), HexUtils.hex2bin(hex));
    }

    @Then("EC private key is {word}")
    public void ecPrivateKeyIs(final String hex) {
        Assert.assertEquals(((ECPrivateKey) privateKey()).getS(), number(hex));
    }

    @Then("RSA modulus is {word}")
    public void rsaModulusIs(final String hex) {
        Assert.assertEquals(((RSAKey) publicKey()).getModulus(), number(hex));
    }

    @Then("RSA public exponent is {word}")
    public void rsaPublicExponentIs(final String hex) {
        Assert.assertEquals(((RSAPublicKey) publicKey()).getPublicExponent(), number(hex));
    }

    @Then("RSA private exponent is {word}")
    public void rsaPrivateExponentIs(final String hex) {
        Assert.assertEquals(((RSAPrivateKey) privateKey()).getPrivateExponent(), number(hex));
    }

    private PlaintextKey key() {
        if (failure != null) {
            Assert.fail("Input failed: " + failure.getMessage(), failure);
        }
        return key;
    }

    private Key used() {
        key();
        return used;
    }

    private PlaintextKeys cardKeys() {
        if (environment.isEmpty()) {
            return PlaintextKeys.fromKeys(components.get("ENC"), components.get("MAC"), components.get("DEK"));
        }
        return PlaintextKeys.fromEnvironment(environment, "GP_KEY").orElseThrow(() -> new AssertionError("No keys"));
    }

    private PlaintextKey material() {
        return key() instanceof Diversified d ? d.key() : key();
    }

    private PublicKey publicKey() {
        return material().getPublic().orElseThrow(() -> new AssertionError("No public key: " + key));
    }

    private PrivateKey privateKey() {
        return material().getPrivate().orElseThrow(() -> new AssertionError("No private key: " + key));
    }

    private static BigInteger number(final String hex) {
        return new BigInteger(1, HexUtils.hex2bin(hex));
    }
}
