// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp.keys;

import apdu4j.core.HexBytes;
import apdu4j.core.HexUtils;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.util.BigIntegers;
import pro.javacard.gp.GPCrypto;
import pro.javacard.gp.GPCurve;
import pro.javacard.gp.GPKeyInfo.GPKey;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAKey;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.stream.Stream;

/**
 * A key given as text: hex, "default" or a PEM file path, with optional type and KDF prefixes.
 * <p>
 * {@link Verbatim} holds bytes that fit more than one type, to be resolved with {@code as()} or {@code typed()}.
 * {@link Secret} is an AES or 3DES key.
 * {@link Diversified} is a KDF template with its master {@link Secret}.
 * {@link Public} and {@link Private} are EC or RSA keys from a point, a scalar or a PEM file.
 */
public sealed interface PlaintextKey {

    default String algorithm() {
        return algorithm(asymmetricKey().orElseThrow());
    }

    default Optional<PublicKey> getPublic() {
        return Optional.empty();
    }

    default Optional<PrivateKey> getPrivate() {
        return Optional.empty();
    }

    default PublicKey publicKey() {
        return typed().getPublic().orElseThrow(() -> new IllegalArgumentException("Not a public key: " + this));
    }

    default PrivateKey privateKey() {
        return typed().getPrivate().orElseThrow(() -> new IllegalArgumentException("Not a private key: " + this));
    }

    default Key secretOrPublic() {
        return typed() instanceof Secret s ? s.secretKey() : publicKey();
    }

    default Key secretOrPrivate() {
        return typed() instanceof Secret s ? s.secretKey() : privateKey();
    }

    default Secret as(final GPKey type) {
        throw new IllegalArgumentException("Not a %s key: %s".formatted(type, this));
    }

    default PlaintextKey as(final String type) {
        if ("aes".equalsIgnoreCase(type)) {
            return as(GPKey.AES);
        } else if ("3des".equalsIgnoreCase(type) || "des3".equalsIgnoreCase(type)) {
            return as(GPKey.DES3);
        } else {
            return as(GPCurve.forName(type).orElseThrow(() -> new IllegalArgumentException("Unknown key type '%s'".formatted(type))));
        }
    }

    default PlaintextKey as(final GPCurve curve) {
        if (asymmetricKey().filter(k -> k instanceof ECKey ec && GPCurve.of(ec) == curve).isEmpty()) {
            throw new IllegalArgumentException("Not a %s key: %s".formatted(curve, this));
        }
        return this;
    }

    default PlaintextKey typed() {
        return this;
    }

    private Optional<Key> asymmetricKey() {
        return getPrivate().map(Key.class::cast).or(() -> getPublic().map(Key.class::cast));
    }

    record Verbatim(HexBytes value) implements PlaintextKey {
        public Verbatim {
            if (readings(value).size() < 2) {
                throw new IllegalArgumentException("Not an ambiguous key length: " + value.len());
            }
        }

        @Override
        public Secret as(final GPKey type) {
            return new Secret(value, type);
        }

        @Override
        public PlaintextKey as(final GPCurve curve) {
            return ec(curve, value.value());
        }

        @Override
        public PlaintextKey typed() {
            if (value.len() == 16) {
                return this;
            } else if (value.len() == 32) {
                return as(GPKey.AES);
            } else {
                return as(Stream.of(GPCurve.secp256r1, GPCurve.secp384r1, GPCurve.secp521r1).filter(c -> fits(c, value.len())).findFirst()
                        .orElseThrow(() -> new IllegalArgumentException("No NIST curve for %d bytes".formatted(value.len()))));
            }
        }

        @Override
        public String algorithm() {
            return "untyped-%d".formatted(value.len());
        }

        @Override
        public String toString() {
            return algorithm();
        }
    }

    record Secret(HexBytes secret, GPKey type) implements PlaintextKey {
        public Secret {
            if (type != GPKey.AES && type != GPKey.DES3) {
                throw new IllegalArgumentException("Not a secret key type: " + type);
            }
            if (!fits(type, secret.len())) {
                throw new IllegalArgumentException("Invalid key length: " + secret.len());
            }
        }

        public SecretKey secretKey() {
            return type == GPKey.DES3 ? GPCrypto.des3key(secret.value()) : GPCrypto.aeskey(secret.value());
        }

        @Override
        public Secret as(final GPKey type) {
            return type == this.type ? this : PlaintextKey.super.as(type);
        }

        @Override
        public String algorithm() {
            return PlaintextKey.algorithm(secretKey());
        }

        @Override
        public String toString() {
            return algorithm();
        }
    }

    record Diversified(String template, Secret key) implements PlaintextKey {
        public Diversified {
            key.as(master(template));
        }

        @Override
        public String algorithm() {
            return key.algorithm();
        }

        @Override
        public String toString() {
            return key + " with " + PlaintextKeys.kdf(template).toUpperCase(Locale.ROOT);
        }
    }

    record Public(PublicKey pub) implements PlaintextKey {
        public Public {
            PlaintextKey.algorithm(pub);
        }

        @Override
        public Optional<PublicKey> getPublic() {
            return Optional.of(pub);
        }

        @Override
        public String toString() {
            return algorithm() + " public";
        }
    }

    record Private(PrivateKey priv, Optional<PublicKey> pub) implements PlaintextKey {
        public Private {
            PlaintextKey.algorithm(priv);
        }

        @Override
        public Optional<PublicKey> getPublic() {
            return pub;
        }

        @Override
        public Optional<PrivateKey> getPrivate() {
            return Optional.of(priv);
        }

        @Override
        public String toString() {
            return algorithm() + " private";
        }
    }

    static PlaintextKey valueOf(final String input) {
        final var stripped = Objects.requireNonNull(input).strip();
        final var last = stripped.lastIndexOf(':') + 1;
        final var v = "default".equalsIgnoreCase(stripped.substring(last).strip())
                ? stripped.substring(0, last) + HexUtils.bin2hex(PlaintextKeys.DEFAULT_KEY())
                : stripped;
        final var colon = v.indexOf(':');
        final var template = colon < 0 ? null : PlaintextKeys.kdf_templates.get(v.substring(0, colon).toLowerCase(Locale.ROOT));
        if (template == null) {
            return parse(v);
        }
        return new Diversified(template, parse(v.substring(colon + 1).strip()).as(master(template)));
    }

    private static GPKey master(final String template) {
        return "kdf3".equals(PlaintextKeys.kdf(template)) ? GPKey.AES : GPKey.DES3;
    }

    private static PlaintextKey parse(final String v) {
        final var bytes = lenientHex(v);
        if (bytes.isPresent()) {
            return bare(bytes.get());
        }
        final var file = asReadableFile(v);
        if (file.isPresent()) {
            return pem(file.get());
        }
        final var colon = v.indexOf(':');
        if (colon >= 3) {
            return bare(HexBytes.b(HexUtils.stringToBin(v.substring(colon + 1)))).as(v.substring(0, colon));
        }
        throw new IllegalArgumentException("Not a key in hex");
    }

    private static PlaintextKey bare(final HexBytes bytes) {
        final var readings = readings(bytes);
        if (readings.isEmpty()) {
            throw new IllegalArgumentException("Invalid key length: " + bytes.len());
        }
        return readings.size() == 1 ? readings.get(0).get() : new Verbatim(bytes);
    }

    private static PlaintextKey pem(final Path file) {
        final var converter = new JcaPEMKeyConverter().setProvider(GPCrypto.BC);
        try (var pem = new PEMParser(Files.newBufferedReader(file, StandardCharsets.US_ASCII))) {
            for (var o = pem.readObject(); o != null; o = pem.readObject()) {
                if (o instanceof PEMKeyPair kp) {
                    return fromPrivate(converter.getKeyPair(kp).getPrivate());
                } else if (o instanceof PrivateKeyInfo pki) {
                    return fromPrivate(converter.getPrivateKey(pki));
                } else if (o instanceof SubjectPublicKeyInfo spki) {
                    return fromPublic(converter.getPublicKey(spki));
                } else if (o instanceof X509CertificateHolder certHolder) {
                    return fromPublic(new JcaX509CertificateConverter().setProvider(GPCrypto.BC).getCertificate(certHolder).getPublicKey());
                } else if (o instanceof PEMEncryptedKeyPair || o instanceof PKCS8EncryptedPrivateKeyInfo) {
                    throw new IllegalArgumentException("Encrypted keys not supported: " + file);
                } else if (o instanceof ASN1ObjectIdentifier || o instanceof X9ECParameters) {
                    continue;
                } else {
                    throw new IllegalArgumentException("Unknown PEM object " + o.getClass().getSimpleName());
                }
            }
            throw new IllegalArgumentException("No key in PEM file " + file);
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalArgumentException("Could not read PEM: " + e.getMessage(), e);
        }
    }

    private static PlaintextKey fromPrivate(final PrivateKey pk) throws GeneralSecurityException {
        if (pk instanceof ECPrivateKey ec) {
            final var curve = GPCurve.of(ec);
            return ec(curve, BigIntegers.asUnsignedByteArray(curve.orderLength(), ec.getS()));
        } else if (pk instanceof RSAPrivateCrtKey rsa) {
            return new Private(pk, Optional.of(KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(rsa.getModulus(), rsa.getPublicExponent()))));
        } else {
            return new Private(pk, Optional.empty());
        }
    }

    private static PlaintextKey fromPublic(final PublicKey pub) {
        if (pub instanceof ECPublicKey ec) {
            final var curve = GPCurve.of(ec);
            return ec(curve, curve.encodePoint(ec));
        } else {
            return new Public(pub);
        }
    }

    private static PlaintextKey ec(final GPCurve curve, final byte[] value) {
        try {
            final var pair = GPCurve.keys(curve, value);
            return pair.getPrivate() == null ? new Public(pair.getPublic()) : new Private(pair.getPrivate(), Optional.of(pair.getPublic()));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Could not read EC key: " + e.getMessage(), e);
        }
    }

    private static List<Supplier<PlaintextKey>> readings(final HexBytes bytes) {
        return Stream.concat(
                Stream.of(GPKey.AES, GPKey.DES3).filter(t -> fits(t, bytes.len())).map(t -> (Supplier<PlaintextKey>) () -> new Secret(bytes, t)),
                Arrays.stream(GPCurve.values()).filter(c -> fits(c, bytes.len())).map(c -> (Supplier<PlaintextKey>) () -> ec(c, bytes.value())))
                .toList();
    }

    private static boolean fits(final GPKey type, final int length) {
        return type == GPKey.DES3 ? length == 16 : length == 16 || length == 24 || length == 32;
    }

    private static boolean fits(final GPCurve curve, final int length) {
        return length == curve.orderLength() || length == 1 + 2 * curve.fieldLength();
    }

    private static Optional<HexBytes> lenientHex(final String v) {
        try {
            return Optional.of(HexBytes.b(HexUtils.stringToBin(v)));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    static String algorithm(final Key key) {
        if (key instanceof ECKey ec) {
            return GPCurve.of(ec).name();
        } else if (key instanceof RSAKey rsa) {
            return "RSA-%d".formatted(rsa.getModulus().bitLength());
        } else if ("AES".equals(key.getAlgorithm())) {
            return "AES-%d".formatted(key.getEncoded().length * 8);
        } else if ("DESede".equals(key.getAlgorithm())) {
            return "3DES";
        } else {
            throw new IllegalArgumentException("Unsupported key: " + key.getAlgorithm());
        }
    }

    private static Optional<Path> asReadableFile(final String v) {
        try {
            final Path p = Paths.get(v);
            return Files.isReadable(p) ? Optional.of(p) : Optional.empty();
        } catch (InvalidPathException e) {
            return Optional.empty();
        }
    }
}
