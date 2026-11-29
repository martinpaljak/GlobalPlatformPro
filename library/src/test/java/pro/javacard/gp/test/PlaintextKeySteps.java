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
import java.net.URISyntaxException;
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
import java.util.Arrays;
import java.util.Locale;
import java.util.function.Supplier;
import java.util.stream.Collectors;

public class PlaintextKeySteps {
    private PlaintextKey key;
    private Key used;
    private PlaintextKeys cardKeys;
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
        attempt(() -> PlaintextKey.valueOf(input));
    }

    @When("input is {string} as {word}")
    public void inputIsAs(final String input, final String type) {
        attempt(() -> PlaintextKey.valueOf(input).as(type));
    }

    @When("input is {string} typed by its length")
    public void inputIsTyped(final String input) {
        attempt(() -> PlaintextKey.valueOf(input).typed());
    }

    @When("{string} is used as {word}")
    public void isUsedAs(final String input, final String use) {
        attempt(() -> {
            final var parsed = PlaintextKey.valueOf(input);
            used = switch (use) {
                case "public" -> parsed.publicKey();
                case "private" -> parsed.privateKey();
                case "secret-or-public" -> parsed.secretOrPublic();
                case "secret-or-private" -> parsed.secretOrPrivate();
                default -> throw new AssertionError("Unknown use: " + use);
            };
            return parsed;
        });
    }

    @When("key file {word} is used as {word}")
    public void keyFileIsUsedAs(final String name, final String use) throws URISyntaxException {
        isUsedAs(Path.of(getClass().getResource("/" + name).toURI()).toString(), use);
    }

    @Then("the key in use is {word} {word}")
    public void keyIsUsed(final String algorithm, final String kind) {
        key();
        Assert.assertEquals(used.getAlgorithm(), algorithm);
        Assert.assertEquals(used instanceof PublicKey ? "public" : used instanceof PrivateKey ? "private" : "secret", kind);
    }

    @When("the environment is {string}")
    public void environmentIs(final String environment) {
        cardKeys = null;
        failure = null;
        try {
            final var env = Arrays.stream(environment.split(" ")).collect(Collectors.toMap(v -> v.split("=")[0], v -> v.split("=")[1]));
            cardKeys = PlaintextKeys.fromEnvironment(env, "GP_KEY").orElseThrow(() -> new AssertionError("No keys"));
        } catch (IllegalArgumentException e) {
            failure = e;
        }
    }

    @Then("the card key version is {int}")
    public void cardKeyVersionIs(final int version) {
        Assert.assertEquals(cardKeys().getKeyInfo().getVersion(), version);
    }

    @Then("in a {word} session it becomes a {word} key set")
    public void becomesKeySet(final String session, final String scp) {
        Assert.assertEquals(cardKeys().scpFor(SCP.valueOf(session)), SCP.valueOf(scp));
    }

    @When("a card key set has ENC {string}, MAC {string} and DEK {string}")
    public void cardKeySet(final String enc, final String mac, final String dek) {
        cardKeys = null;
        failure = null;
        try {
            cardKeys = PlaintextKeys.fromKeys(component(enc), component(mac), component(dek));
        } catch (IllegalArgumentException e) {
            failure = e;
        }
    }

    @When("a master key {string} is configured with KDF {string}")
    public void masterKeyWithKdf(final String input, final String kdf) {
        cardKeys = null;
        failure = null;
        try {
            cardKeys = PlaintextKeys.fromMasterKey(PlaintextKey.valueOf(input));
            cardKeys.setDiversifier(kdf);
        } catch (IllegalArgumentException e) {
            failure = e;
        }
    }

    @When("the card key set is used with {word} and KDD {word}")
    public void useCardKeySet(final String scp, final String kdd) {
        cardKeys = cardKeys().diversify(SCP.valueOf(scp), HexUtils.hex2bin(kdd));
    }

    @Then("the card key KCVs are ENC {word}, MAC {word} and DEK {word}")
    public void cardKeyKcvs(final String enc, final String mac, final String dek) {
        Assert.assertEquals(HexUtils.bin2hex(cardKeys().kcv(KeyPurpose.ENC)), enc, "ENC KCV");
        Assert.assertEquals(HexUtils.bin2hex(cardKeys().kcv(KeyPurpose.MAC)), mac, "MAC KCV");
        Assert.assertEquals(HexUtils.bin2hex(cardKeys().kcv(KeyPurpose.DEK)), dek, "DEK KCV");
    }

    @Then("the card key set is rejected")
    public void cardKeySetRejected() {
        Assert.assertNotNull(failure, "Accepted an invalid card key set");
    }

    private static PlaintextKey component(final String value) {
        return value.isEmpty() ? null : PlaintextKey.valueOf(value);
    }

    private void attempt(final Supplier<PlaintextKey> parse) {
        key = null;
        failure = null;
        try {
            key = parse.get();
        } catch (final IllegalArgumentException e) {
            failure = e;
        }
    }

    @Then("it is rejected")
    public void itIsRejected() {
        Assert.assertNotNull(failure, "Accepted as " + key);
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

    private PlaintextKeys cardKeys() {
        if (failure != null) {
            Assert.fail("Card key set failed: " + failure.getMessage(), failure);
        }
        return cardKeys;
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
