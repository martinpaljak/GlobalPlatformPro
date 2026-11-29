// SPDX-FileCopyrightText: 2015 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp.keys;

import apdu4j.core.HexUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import pro.javacard.gp.*;

import javax.crypto.NoSuchPaddingException;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.stream.Stream;

import static pro.javacard.gp.GPSecureChannelVersion.SCP.*;
import static pro.javacard.tlv.TLV.ba;

// Handles plaintext card keys.
// Supports diversification of card keys with a few known algorithms.
public final class PlaintextKeys extends GPCardKeys {
    private static final Logger logger = LoggerFactory.getLogger(PlaintextKeys.class);

    // After diversify() we know for which protocol we have keys for, unless known before
    private static final byte[] defaultKeyBytes = HexUtils.hex2bin("404142434445464748494A4B4C4D4E4F");

    public static byte[] DEFAULT_KEY() {
        return defaultKeyBytes.clone();
    }

    // Derivation constants for session keys
    public static final Map<KeyPurpose, byte[]> SCP02_CONSTANTS;
    public static final Map<KeyPurpose, Byte> SCP03_CONSTANTS;

    static {
        final var scp2 = new HashMap<KeyPurpose, byte[]>();
        scp2.put(KeyPurpose.MAC, ba(0x01, 0x01));
        scp2.put(KeyPurpose.RMAC, ba(0x01, 0x02));
        scp2.put(KeyPurpose.DEK, ba(0x01, 0x81));
        scp2.put(KeyPurpose.ENC, ba(0x01, 0x82));
        SCP02_CONSTANTS = Collections.unmodifiableMap(scp2);

        final var scp3 = new HashMap<KeyPurpose, Byte>();
        scp3.put(KeyPurpose.ENC, (byte) 0x04);
        scp3.put(KeyPurpose.MAC, (byte) 0x06);
        scp3.put(KeyPurpose.RMAC, (byte) 0x07);
        SCP03_CONSTANTS = Collections.unmodifiableMap(scp3);
    }

    public static final Map<String, String> kdf_templates;

    static {
        final var kdfs = new HashMap<String, String>();
        kdfs.put("emv", "$4 $5 $6 $7 $8 $9 0xF0 $k $4 $5 $6 $7 $8 $9 0x0F $k");
        kdfs.put("visa2", "$0 $1 $4 $5 $6 $7 0xF0 $k $0 $1 $4 $5 $6 $7 0x0F $k");
        kdfs.put("visa", "$0 $1 $2 $3 $8 $9 0xF0 $k $0 $1 $2 $3 $8 $9 0x0F $k");
        kdfs.put("kdf3", "$_ 0x00 0x00 0x00 $k 0x00 $0 $1 $2 $3 $4 $5 $6 $7 $8 $9");
        kdf_templates = Collections.unmodifiableMap(kdfs);
    }

    public static String kdf(final String template) {
        return kdf_templates.entrySet().stream().filter(e -> e.getValue().equals(template)).map(Map.Entry::getKey).findFirst().orElse(template);
    }

    // If diverisification is to be used
    private String kdf_template;

    public String getTemplate() {
        return kdf_template;
    }

    // Keyset version
    private int version = 0x00;

    private GPKeyInfo.GPKey keyType;

    // Holds the unmodified master key
    private byte[] masterKey;

    // Holds card-specific keys. They shall be diversified in-place, as needed
    private HashMap<KeyPurpose, byte[]> cardKeys = new HashMap<>();

    private PlaintextKeys(final byte[] master, final String d) {
        this(master, master, master, d);
        masterKey = master.clone();
    }

    private PlaintextKeys(final byte[] enc, final byte[] mac, final byte[] dek, final String d) {
        cardKeys.put(KeyPurpose.ENC, enc.clone());
        cardKeys.put(KeyPurpose.MAC, mac.clone());
        cardKeys.put(KeyPurpose.DEK, dek.clone());
        kdf_template = d;
    }

    public static Optional<PlaintextKeys> fromEnvironment() {
        return fromEnvironment(System.getenv(), "GP_KEY");
    }

    static byte[] validateKey(final byte[] k) {
        if (k.length != 16 && k.length != 24 && k.length != 32) {
            throw new IllegalArgumentException("Invalid key length %d: %s".formatted(k.length, HexUtils.bin2hex(k)));
        }
        return k;
    }

    public static Optional<PlaintextKeys> fromBytes(final byte[] enc, final byte[] mac, final byte[] dek, final byte[] mk, final String kdf, final byte[] kdd,
            final int ver) {
        if ((enc != null || mac != null || dek != null) && (enc == null || mac == null || dek == null || mk != null)) {
            throw new IllegalArgumentException("Either all or nothing of enc/mac/dek keys must be set, and no mk at the same time!");
        }

        if (enc != null && mac != null && dek != null) {
            logger.trace("Using three individual keys");
            final byte[] encbytes = validateKey(enc);
            final byte[] macbytes = validateKey(mac);
            final byte[] dekbytes = validateKey(dek);

            final PlaintextKeys keys = PlaintextKeys.fromKeys(encbytes, macbytes, dekbytes);
            if (ver != 0) {
                keys.setVersion(ver);
            }
            if (kdf != null) {
                logger.warn("Different keys and using derivation, is this right?");
                keys.setDiversifier(kdf);
            }
            return Optional.of(keys);
        } else if (mk != null) {
            logger.trace("Using a master key");
            final byte[] master = validateKey(mk);
            final PlaintextKeys keys = PlaintextKeys.fromMasterKey(master);
            if (kdf != null) {
                keys.setDiversifier(kdf);
            } else {
                logger.warn("Using master key without derivation, is this right?");
            }

            // If the actual KDD does not match for some reason what is returned by the card, allow for easy override
            if (kdd != null) {
                keys.kdd = kdd.clone();
            }
            if (ver != 0) {
                keys.setVersion(ver);
            }
            return Optional.of(keys);
        } else {
            return Optional.empty();
        }
    }

    public static Optional<PlaintextKeys> fromStrings(String enc, String mac, String dek, String mk, String div, String kdd, String ver) {
        if ((enc != null || mac != null || dek != null) && (enc == null || mac == null || dek == null || mk != null)) {
            throw new IllegalArgumentException("Either all or nothing of enc/mac/dek keys must be set, and no mk at the same time!");
        }
        if (enc != null && mac != null && dek != null) {
            logger.trace("Using three individual keys");
            final byte[] encbytes = validateKey(HexUtils.stringToBin(enc));
            final byte[] macbytes = validateKey(HexUtils.stringToBin(mac));
            final byte[] dekbytes = validateKey(HexUtils.stringToBin(dek));

            final PlaintextKeys keys = PlaintextKeys.fromKeys(encbytes, macbytes, dekbytes);
            if (ver != null) {
                keys.setVersion(GPUtils.intValue(ver));
            }
            if (div != null) {
                final var kdf = kdf_templates.getOrDefault(div, div);
                logger.warn("Different keys and using derivation, is this right?");
                keys.setDiversifier(kdf);
            }
            return Optional.of(keys);
        } else if (mk != null) {
            logger.trace("Using a master key");
            final byte[] master = validateKey(HexUtils.stringToBin(mk));
            final PlaintextKeys keys = PlaintextKeys.fromMasterKey(master);
            if (div != null) {
                keys.setDiversifier(kdf_templates.getOrDefault(div, div));
            } else {
                logger.warn("Using master key without derivation, is this right?");
            }

            // If the actual KDD does not match for some reason what is returned by the card, allow for easy override
            if (kdd != null) {
                keys.kdd = HexUtils.stringToBin(kdd);
            }
            if (ver != null) {
                keys.setVersion(GPUtils.intValue(ver));
            }
            return Optional.of(keys);
        } else {
            return Optional.empty();
        }
    }

    // Returns empty if no variables present, throws illegal argument if variable invalid
    public static Optional<PlaintextKeys> fromEnvironment(final Map<String, String> env, final String prefix) {
        final var enc = env.get(prefix + "_ENC");
        final var mac = env.get(prefix + "_MAC");
        final var dek = env.get(prefix + "_DEK");
        final var mk = env.get(prefix);
        var div = env.get(prefix + "_KDF");
        if (div != null) {
            div = kdf_templates.getOrDefault(div, div);
        }
        final var kdd = env.get(prefix + "_KDD");
        final var ver = env.get(prefix + "_VER");
        final var r = fromStrings(enc, mac, dek, mk, div, kdd, ver);
        r.ifPresent(keys -> logger.debug("Got keys from environment, prefix=" + prefix));
        return r;
    }

    public static PlaintextKeys fromMasterKey(final byte[] master) {
        return new PlaintextKeys(master, null);
    }

    public static PlaintextKeys fromMasterKey(final byte[] master, final String kdf) {
        return new PlaintextKeys(master, kdf);
    }

    public static PlaintextKeys fromMasterKey(final PlaintextKey key) {
        if (key instanceof PlaintextKey.Diversified d) {
            final var keys = fromMasterKey(d.key());
            keys.setDiversifier(d.template());
            return keys;
        } else if (key instanceof PlaintextKey.Secret secret) {
            final var keys = fromMasterKey(secret.secret().value());
            keys.keyType = secret.type();
            return keys;
        } else if (key instanceof PlaintextKey.Verbatim v) {
            final var keys = fromMasterKey(validateKey(v.value().value()));
            if (v.value().len() > 16) {
                keys.keyType = GPKeyInfo.GPKey.AES;
            }
            return keys;
        } else {
            throw new IllegalArgumentException("Not a secret key: " + key);
        }
    }

    public static PlaintextKeys fromKeys(final PlaintextKey enc, final PlaintextKey mac, final PlaintextKey dek) {
        if (enc == null || mac == null || dek == null) {
            throw new IllegalArgumentException("ENC, MAC and DEK must all be supplied");
        }
        if (Stream.of(enc, mac, dek).anyMatch(PlaintextKey.Diversified.class::isInstance)) {
            throw new IllegalArgumentException("ENC, MAC and DEK can not be diversified");
        }
        final var components = List.of(fromMasterKey(enc), fromMasterKey(mac), fromMasterKey(dek));
        final var types = components.stream().map(k -> k.keyType).filter(Objects::nonNull).distinct().toList();
        if (types.size() > 1) {
            throw new IllegalArgumentException("ENC, MAC and DEK must have the same key type");
        }
        final var encBytes = components.get(0).masterKey;
        final var macBytes = components.get(1).masterKey;
        final var dekBytes = components.get(2).masterKey;
        if (encBytes.length != macBytes.length || encBytes.length != dekBytes.length) {
            throw new IllegalArgumentException("ENC, MAC and DEK must have the same key length");
        }
        final var keys = fromKeys(encBytes, macBytes, dekBytes);
        keys.keyType = types.isEmpty() ? null : types.get(0);
        return keys;
    }

    public static PlaintextKeys defaultKey() {
        return new PlaintextKeys(defaultKeyBytes, null);
    }

    public static PlaintextKeys fromKeys(final byte[] enc, final byte[] mac, final byte[] dek) {
        return new PlaintextKeys(enc, mac, dek, null);
    }

    byte[] diversify(final byte[] k, final KeyPurpose usage, final byte[] kdd, final String kdf) throws GPException {
        String template = kdf_template_expand(kdf, kdd, usage.getValue());
        try {
            final byte[] kv;
            if (scp == SCP03) {
                template = kdf_template_bitlength(template, k.length * 8);

                final byte[] a = kdf_template_finalize(kdf_template_blocka(template));
                final byte[] b = kdf_template_finalize(kdf_template_blockb(template));
                return GPCrypto.scp03_kdf(k, a, b, k.length);
            } else {
                kv = kdf_template_finalize(template);
                return GPCrypto.des3_ecb(kv, k);
            }
        } catch (GeneralSecurityException e) {
            throw new RuntimeException("KDF failed", e);
        }
    }

    public GPSecureChannelVersion.SCP scpFor(final GPSecureChannelVersion.SCP session) {
        if (keyType == null) {
            return session;
        }
        return keyType == GPKeyInfo.GPKey.AES ? SCP03 : SCP02;
    }

    public Optional<byte[]> getMasterKey() {
        return Optional.ofNullable(masterKey);
    }

    @Override
    public GPKeyInfo getKeyInfo() {
        // all keys are of same length
        final var aKey = cardKeys.get(KeyPurpose.ENC);
        final GPKeyInfo.GPKey type;
        if (keyType != null) {
            type = keyType;
        } else if (aKey.length > 16 || scp == SCP03) {
            type = GPKeyInfo.GPKey.AES;
        } else {
            type = GPKeyInfo.GPKey.DES3;
        }
        return new GPKeyInfo(version, 0x01, aKey.length, type);
    }

    @Override
    // data must be padded by caller
    public byte[] encrypt(final byte[] data, final byte[] sessionContext) throws GeneralSecurityException {
        if (scp == SCP02) {
            final var sdek = deriveSessionKeySCP02(cardKeys.get(KeyPurpose.DEK), KeyPurpose.DEK, sessionContext);
            return GPCrypto.des3_ecb(data, sdek);
        } else if (scp == SCP01) {
            return GPCrypto.des3_ecb(data, cardKeys.get(KeyPurpose.DEK));
        } else if (scp == SCP03) {
            return GPCrypto.aes_cbc(data, cardKeys.get(KeyPurpose.DEK), new byte[16]);
        } else {
            throw new IllegalStateException("Unknown SCP version");
        }
    }

    @Override
    public byte[] encryptKey(final GPCardKeys key, final KeyPurpose p, final byte[] sessionContext) throws GeneralSecurityException {
        if (!(key instanceof PlaintextKeys other)) {
            throw new IllegalArgumentException(getClass().getName() + " can only handle " + getClass().getName());
        }
        return switch (scp) {
            case SCP01 -> {
                logger.debug("Encrypting {} value (KCV={}) with DEK (KCV={})", p, HexUtils.bin2hex(other.kcv(p)), HexUtils.bin2hex(kcv(KeyPurpose.DEK)));
                yield GPCrypto.des3_ecb(other.cardKeys.get(p), cardKeys.get(KeyPurpose.DEK));
            }
            case SCP02 -> {
                final var sdek = deriveSessionKeySCP02(cardKeys.get(KeyPurpose.DEK), KeyPurpose.DEK, sessionContext);
                logger.debug("Encrypting {} value (KCV={}) with S-DEK (KCV={})", p, HexUtils.bin2hex(other.kcv(p)), HexUtils.bin2hex(GPCrypto.kcv_3des(sdek)));
                yield GPCrypto.des3_ecb(other.cardKeys.get(p), sdek);
            }
            case SCP03 -> {
                logger.debug("Encrypting {} value (KCV={}) with DEK (KCV={})", p, HexUtils.bin2hex(other.kcv(p)), HexUtils.bin2hex(kcv(KeyPurpose.DEK)));
                final var otherkey = other.cardKeys.get(p);
                // Pad with random
                final var n = 16 * ((otherkey.length + 15) / 16);
                final byte[] plaintext = GPCrypto.random(n);
                System.arraycopy(otherkey, 0, plaintext, 0, otherkey.length);
                // encrypt
                yield GPCrypto.aes_cbc(plaintext, cardKeys.get(KeyPurpose.DEK), new byte[16]);
            }
            default -> throw new GPException("Illegal SCP");
        };
    }

    @Override
    public byte[] getSessionKey(final KeyPurpose p, final byte[] session_kdd) {
        // Calculate session key (ENC-MAC-DEK[-RMAC])
        return switch (scp) {
            case SCP01 -> deriveSessionKeySCP01(cardKeys.get(p), p, session_kdd);
            case SCP02 -> p == KeyPurpose.RMAC
                    ? deriveSessionKeySCP02(cardKeys.get(KeyPurpose.MAC), KeyPurpose.RMAC, session_kdd)
                    : deriveSessionKeySCP02(cardKeys.get(p), p, session_kdd);
            case SCP03 -> p == KeyPurpose.RMAC
                    ? deriveSessionKeySCP03(cardKeys.get(KeyPurpose.MAC), KeyPurpose.RMAC, session_kdd)
                    : deriveSessionKeySCP03(cardKeys.get(p), p, session_kdd);
            default -> throw new IllegalStateException("Unknown SCP");
        };
    }

    @Override
    public byte[] kcv(final KeyPurpose p) {
        final var k = cardKeys.get(p);

        if (keyType != null) {
            return keyType == GPKeyInfo.GPKey.AES ? GPCrypto.kcv_aes(k) : GPCrypto.kcv_3des(k);
        } else if (scp == SCP03) {
            return GPCrypto.kcv_aes(k);
        } else if (scp == SCP01 || scp == SCP02) {
            return GPCrypto.kcv_3des(k);
        } else {
            if (k.length == 16) {
                logger.warn("Don't know how to calculate KCV, defaulting to SCP02");
                return GPCrypto.kcv_3des(k);
            } else {
                logger.warn("Don't know how to calculate KCV, defaulting to SCP03");
                return GPCrypto.kcv_aes(k);
            }
        }
    }

    public void setVersion(final int version) {
        this.version = version;
    }

    private byte[] deriveSessionKeySCP01(final byte[] cardKey, final KeyPurpose p, final byte[] kdd) {
        if (p == KeyPurpose.DEK) {
            return cardKey;
        }

        if (p == KeyPurpose.RMAC) {
            return null;
        }

        final byte[] derivationData = new byte[16];
        System.arraycopy(kdd, 12, derivationData, 0, 4);
        System.arraycopy(kdd, 0, derivationData, 4, 4);
        System.arraycopy(kdd, 8, derivationData, 8, 4);
        System.arraycopy(kdd, 4, derivationData, 12, 4);

        try {
            return GPCrypto.des3_ecb(derivationData, cardKey);
        } catch (NoSuchAlgorithmException | NoSuchPaddingException e) {
            throw new IllegalStateException("Can not calculate session keys", e);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException("Session key calculation failed", e);
        }
    }

    private byte[] deriveSessionKeySCP02(final byte[] cardKey, final KeyPurpose p, final byte[] sequence) {
        try {
            final byte[] derivationData = new byte[16];
            // constant(2) | counter(2) | 0x00(12)
            System.arraycopy(SCP02_CONSTANTS.get(p), 0, derivationData, 0, 2);
            System.arraycopy(sequence, 0, derivationData, 2, 2);
            return GPCrypto.des3_cbc(derivationData, cardKey, new byte[8]);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException("Session keys calculation failed.", e);
        }
    }

    private byte[] deriveSessionKeySCP03(final byte[] cardKey, final KeyPurpose p, final byte[] kdd) {
        if (p == KeyPurpose.DEK) {
            return cardKey;
        }
        return GPCrypto.scp03_kdf(cardKey, SCP03_CONSTANTS.get(p), kdd, cardKey.length * 8);
    }

    @Override
    public PlaintextKeys diversify(final GPSecureChannelVersion.SCP scp, final byte[] kdd) {
        if (kdd != null && kdd.length > 10) {
            throw new IllegalArgumentException("KDD too long: " + kdd.length);
        }
        if (keyType != null && keyType != (scp == SCP03 ? GPKeyInfo.GPKey.AES : GPKeyInfo.GPKey.DES3)) {
            throw new IllegalArgumentException("Key type " + keyType + " is incompatible with " + scp);
        }
        // Set SCP and KDD and diversification state
        super.diversify(scp, kdd);

        // Do nothing
        if (kdf_template == null) {
            return this;
        }

        logger.debug("KDF: applying '{}' to {} KDD {}", kdf_template, scp, HexUtils.bin2hex(kdd));

        // Calculate per-card keys from master key(s), if needed
        cardKeys.replaceAll((purpose, key) -> diversify(key, purpose, kdd, kdf_template));
        return this;
    }

    @Override
    public String toString() {
        final var enc = HexUtils.bin2hex(cardKeys.get(KeyPurpose.ENC));
        final var enc_kcv = HexUtils.bin2hex(kcv(KeyPurpose.ENC));

        final var mac = HexUtils.bin2hex(cardKeys.get(KeyPurpose.MAC));
        final var mac_kcv = HexUtils.bin2hex(kcv(KeyPurpose.MAC));

        final var dek = HexUtils.bin2hex(cardKeys.get(KeyPurpose.DEK));
        final var dek_kcv = HexUtils.bin2hex(kcv(KeyPurpose.DEK));

        return "ENC=%s (KCV: %s) MAC=%s (KCV: %s) DEK=%s (KCV: %s) for %s".formatted(enc, enc_kcv, mac, mac_kcv, dek, dek_kcv, scp);
    }

    public void setDiversifier(String template) {
        if (this.kdf_template != null) {
            throw new IllegalArgumentException("KDF already set");
        }
        final var name = kdf(template);
        if (keyType != null && kdf_templates.containsKey(name)) {
            final var required = "kdf3".equals(name) ? GPKeyInfo.GPKey.AES : GPKeyInfo.GPKey.DES3;
            if (keyType != required) {
                throw new IllegalArgumentException("Key type " + keyType + " is incompatible with KDF " + name);
            }
        }
        this.kdf_template = template;
    }

    @Override
    public byte[] scp3_kdf(final KeyPurpose purpose, final byte[] a, final byte[] b, final int bytes) {
        return GPCrypto.scp03_kdf(cardKeys.get(purpose), a, b, bytes);
    }

    static String kdf_template_expand(String template, byte[] kdd, byte keytype) {
        // Make everything lower case
        template = template.toLowerCase(Locale.ENGLISH);
        // Remove spaces
        template = template.replace(" ", "");
        // Remove hex indicators
        template = template.replace("0x", "");

        // replace $0..$f - KDD data
        for (var i = 0; i < kdd.length; i++) {
            template = template.replace("$%x".formatted(i), "%02x".formatted(kdd[i]));
        }
        // replace $k - key type
        template = template.replace("$k", "%02x".formatted(keytype));

        // $_ and $l$l will be replaced in KDF3 code.
        return template;
    }

    static String kdf_template_bitlength(String template, int bits) {
        return template.replace("$l$l", "%04x".formatted(bits));
    }

    static String kdf_template_blocka(String template) {
        final var pos = template.indexOf("$_");
        if (pos == -1) {
            throw new IllegalArgumentException("Invalid template (missing '$_'): " + template);
        }
        return template.substring(0, pos);
    }

    static String kdf_template_blockb(String template) {
        final var pos = template.indexOf("$_");
        if (pos == -1) {
            throw new IllegalArgumentException("Invalid template (missing '$_'): " + template);
        }
        return template.substring(pos + 2);
    }

    static byte[] kdf_template_finalize(String template) throws IllegalArgumentException {
        if (template.contains("$")) {
            throw new IllegalArgumentException("Invalid template (still includes '$'): " + template);
        }
        return HexUtils.hex2bin(template);
    }
}
