// SPDX-FileCopyrightText: 2015 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DLSequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.generators.KDFCounterBytesGenerator;
import org.bouncycastle.crypto.macs.CMac;
import org.bouncycastle.crypto.params.KDFCounterParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.interfaces.ECKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;

// Various cryptographic primitives used for secure channel or plaintext keys
public final class GPCrypto {
    private static final Logger log = LoggerFactory.getLogger(GPCrypto.class);

    private GPCrypto() {}

    private static final byte[] one_bytes_16 = new byte[] { 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01 };

    // List of used ciphers.
    public static final String DES3_CBC_CIPHER = "DESede/CBC/NoPadding";
    public static final String DES3_ECB_CIPHER = "DESede/ECB/NoPadding";
    static final String DES_CBC_CIPHER = "DES/CBC/NoPadding";
    static final String DES_ECB_CIPHER = "DES/ECB/NoPadding";
    static final String AES_CBC_CIPHER = "AES/CBC/NoPadding";

    // Not registered globally. Needed for the brainpool curves of GPC 2.3.1 Table B-2, which SunEC does not implement.
    public static final Provider BC = new BouncyCastleProvider();

    // Shared random
    private static final SecureRandom rnd;

    static {
        try {
            rnd = SecureRandom.getInstance("SHA1PRNG");
            rnd.nextBytes(new byte[2]); // Force seeding
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("Need SecureRandom to run");
        }
    }

    public static byte[] random(final int num) {
        final byte[] bytes = new byte[num];
        rnd.nextBytes(bytes);
        return bytes;
    }

    public static byte[] pad80(final byte[] text, final int blocksize) {
        final var total = (text.length / blocksize + 1) * blocksize;
        final byte[] result = Arrays.copyOfRange(text, 0, total);
        result[text.length] = (byte) 0x80;
        return result;
    }

    public static byte[] unpad80(final byte[] text) throws BadPaddingException {
        if (text.length < 1) {
            throw new BadPaddingException("Invalid ISO 7816-4 padding");
        }
        var offset = text.length - 1;
        while (offset > 0 && text[offset] == 0) {
            offset--;
        }
        if (text[offset] != (byte) 0x80) {
            throw new BadPaddingException("Invalid ISO 7816-4 padding");
        }
        return Arrays.copyOf(text, offset);
    }

    private static void buffer_increment(byte[] buffer, int offset, int len) {
        if (len < 1) {
            return;
        }
        for (var i = offset + len - 1; i >= offset; i--) {
            if (buffer[i] != (byte) 0xFF) {
                buffer[i]++;
                break;
            } else {
                buffer[i] = (byte) 0x00;
            }
        }
    }

    public static void buffer_increment(final byte[] buffer) {
        buffer_increment(buffer, 0, buffer.length);
    }

    public static byte[] aes_cbc(byte[] data, byte[] key, byte[] iv) throws GeneralSecurityException {
        final Cipher c = Cipher.getInstance(AES_CBC_CIPHER);
        c.init(Cipher.ENCRYPT_MODE, aeskey(key), new IvParameterSpec(iv));
        return c.doFinal(data);
    }

    public static byte[] aes_cbc_decrypt(byte[] data, byte[] key, byte[] iv) throws GeneralSecurityException {
        final Cipher c = Cipher.getInstance(AES_CBC_CIPHER);
        c.init(Cipher.DECRYPT_MODE, aeskey(key), new IvParameterSpec(iv));
        return c.doFinal(data);
    }

    public static byte[] des3_cbc(byte[] data, byte[] key, byte[] iv) throws GeneralSecurityException {
        final Cipher cipher = Cipher.getInstance(DES3_CBC_CIPHER);
        cipher.init(Cipher.ENCRYPT_MODE, des3key(key), new IvParameterSpec(iv));
        return cipher.doFinal(data);
    }

    public static byte[] des_cbc(byte[] data, byte[] key, byte[] iv) throws GeneralSecurityException {
        final Cipher cipher = Cipher.getInstance(DES_CBC_CIPHER);
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(resize_des(key, 8), "DES"), new IvParameterSpec(iv));
        return cipher.doFinal(data);
    }

    public static byte[] des_ecb(final byte[] data, final byte[] key) throws GeneralSecurityException {
        final Cipher cipher = Cipher.getInstance(DES_ECB_CIPHER);
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(resize_des(key, 8), "DES"));
        return cipher.doFinal(data);
    }

    public static byte[] des3_ecb(final byte[] data, final byte[] key) throws GeneralSecurityException {
        final Cipher cipher = Cipher.getInstance(DES3_ECB_CIPHER);
        cipher.init(Cipher.ENCRYPT_MODE, des3key(key));
        return cipher.doFinal(data);
    }

    // 3des mac over unpadded data
    public static byte[] mac_3des(byte[] text, byte[] key, byte[] iv) {
        try {
            final byte[] d = pad80(text, 8);
            final byte[] cgram = des3_cbc(d, key, iv);
            // rightmost 8 bytes
            return Arrays.copyOfRange(cgram, cgram.length - 8, cgram.length);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException("MAC computation failed", e);
        }
    }

    // The weird mac used in SCP02, over unpadded data
    public static byte[] mac_des_3des(byte[] key, byte[] data, byte[] iv) {
        try {
            // Pad input data
            final byte[] d = pad80(data, 8);

            // If payload is more than 8 bytes, do one pass of des_cbc of everything but the last 8 (padded) bytes
            // and use the rightmost 8 bytes of that as the IV for the full cbc.
            if (d.length > 8) {
                final byte[] des = GPCrypto.des_cbc(Arrays.copyOf(d, d.length - 8), key, iv);
                iv = Arrays.copyOfRange(des, des.length - 8, des.length);
            }

            // Do des3_cbc of either last or only 8 bytes with the IV depending on payload length
            final byte[] cgram = GPCrypto.des3_cbc(Arrays.copyOfRange(d, d.length - 8, d.length), key, iv);

            // Rightmost 8 bytes is the MAC
            return Arrays.copyOfRange(cgram, cgram.length - 8, cgram.length);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException("MAC computation failed", e);
        }
    }

    // SCP03 related
    public static byte[] aes_cmac(final byte[] key, final byte[] data, final int lengthBits) {
        // Use BouncyCastle light interface.
        final var cipher = AESEngine.newInstance();
        final var cmac = new CMac(cipher);
        cmac.init(new KeyParameter(key));
        cmac.update(data, 0, data.length);
        final byte[] out = new byte[cmac.getMacSize()];
        cmac.doFinal(out, 0);
        return Arrays.copyOf(out, lengthBits / 8);
    }

    public static byte[] aes_cmac(final SecretKey key, final byte[] data, final int lengthBits) throws GeneralSecurityException {
        final var mac = Mac.getInstance("AESCMAC", BC);
        mac.init(key);
        mac.update(data);
        return Arrays.copyOf(mac.doFinal(), lengthBits / 8);
    }

    public static byte[] scp03_kdf_blocka(final byte constant, final int blocklen_bits) {
        // 11 bytes
        final byte[] label = new byte[] { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

        final var bo = new ByteArrayOutputStream();
        bo.writeBytes(label); // 11 bytes of label
        bo.write(constant); // constant for the last byte
        bo.write(0x00); // separator
        bo.write((blocklen_bits >> 8) & 0xFF); // block size in two bytes
        bo.write(blocklen_bits & 0xFF);
        return bo.toByteArray();
    }

    // GP 2.2.1 Amendment D v 1.1.1
    public static byte[] scp03_kdf(final byte[] key, final byte constant, final byte[] context, final int blocklen_bits) {
        final byte[] blocka = scp03_kdf_blocka(constant, blocklen_bits);
        final var blockb = context;
        return scp03_kdf(key, blocka, blockb, blocklen_bits / 8);
    }

    // Generic KDF in counter mode with one byte counter.
    public static byte[] scp03_kdf(final byte[] key, final byte[] a, final byte[] b, final int bytes) {
        final var cipher = AESEngine.newInstance();
        final var cmac = new CMac(cipher);
        final var kdf = new KDFCounterBytesGenerator(cmac);
        kdf.init(new KDFCounterParameters(key, a, b, 8)); // counter size is in bits
        final byte[] cgram = new byte[bytes];
        kdf.generateBytes(cgram, 0, cgram.length);
        return cgram;
    }

    // GPC 2.2.1 Amendment D 7.2.2
    public static byte[] kcv_aes(final byte[] key) {
        try {
            return Arrays.copyOfRange(aes_cbc(one_bytes_16, key, new byte[16]), 0, 3);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException("Could not calculate KCV", e);
        }
    }

    // Some cards/vendors do KCV-s over 0x00 bytes, not 0x01 bytes
    public static byte[] kcv_aes0(final byte[] key) {
        try {
            return Arrays.copyOfRange(aes_cbc(new byte[16], key, new byte[16]), 0, 3);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException("Could not calculate KCV", e);
        }
    }

    public static byte[] kcv_3des(final byte[] key) {
        try {
            return Arrays.copyOf(des3_ecb(new byte[8], key), 3);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException("Could not calculate KCV", e);
        }
    }

    public static SecretKey des3key(final byte[] v) {
        return new SecretKeySpec(resize_des(v, 24), "DESede");
    }

    public static SecretKey aeskey(final byte[] v) {
        return new SecretKeySpec(v, "AES");
    }

    public static byte[] rsa_sign(final RSAPrivateKey key, final byte[] dtbs) throws GeneralSecurityException {
        final var keylen = (key.getModulus().bitLength() + 7) / 8;
        if (keylen == 128) {
            return rsa_scheme1(key, dtbs);
        } else {
            return rsa_scheme2(key, dtbs);
        }
    }

    public static boolean rsa_verify(final RSAPublicKey key, final byte[] dtbs, final byte[] signature) throws GeneralSecurityException {
        final var keylen = (key.getModulus().bitLength() + 7) / 8;
        if (signature.length != keylen) {
            return false;
        }
        final var verifier = keylen == 128 ? Signature.getInstance("SHA1withRSA") : rsa_pss();
        verifier.initVerify(key);
        verifier.update(dtbs);
        return verifier.verify(signature);
    }

    private static Signature rsa_pss() throws GeneralSecurityException {
        final var mgf = MGF1ParameterSpec.SHA256;
        final var signature = Signature.getInstance("RSASSA-PSS");
        signature.setParameter(new PSSParameterSpec(mgf.getDigestAlgorithm(), "MGF1", mgf, 32, PSSParameterSpec.TRAILER_FIELD_BC));
        return signature;
    }

    public static byte[] rsa_scheme2(final RSAPrivateKey key, final byte[] dtbs) throws GeneralSecurityException {
        // B.3.2 Scheme2 of RSA keys above 1k
        final var signer = rsa_pss();
        signer.initSign(key);
        signer.update(dtbs);
        return signer.sign();
    }

    public static byte[] rsa_scheme1(final RSAPrivateKey key, final byte[] dtbs) throws GeneralSecurityException {
        // B.3.1 Scheme1 of RSA keys up to 1k
        final Signature signer = Signature.getInstance("SHA1withRSA");
        signer.initSign(key);
        signer.update(dtbs);
        return signer.sign();
    }

    private static String ecdsa(final ECKey key) {
        return GPCurve.of(key).digest().replace("-", "") + "withECDSA";
    }

    // The signature is the concatenation of r and s, as specified in TR-03111
    public static byte[] ecdsa_plain(final PrivateKey key, final byte[] dtbs) throws GeneralSecurityException {
        if (!(key instanceof ECPrivateKey eckey)) {
            throw new InvalidKeyException("Not an EC key: " + key.getAlgorithm());
        }
        final var signer = Signature.getInstance(ecdsa(eckey), BC);
        signer.initSign(key);
        signer.update(dtbs);
        return der2rs(signer.sign(), GPCurve.of(eckey).orderLength());
    }

    public static boolean ecdsa_plain_verify(final ECPublicKey key, final byte[] dtbs, final byte[] signature) throws GeneralSecurityException {
        return ecdsa_plain_verify(key, dtbs, signature, true);
    }

    public static boolean ecdsa_plain_verify(final ECPublicKey key, final byte[] dtbs, final byte[] signature, final boolean strict)
            throws GeneralSecurityException {
        final var len = GPCurve.of(key).orderLength();
        if (signature.length == 2 * len) {
            if (!inRange(key, Arrays.copyOf(signature, len)) || !inRange(key, Arrays.copyOfRange(signature, len, 2 * len))) {
                return false;
            }
            final var verifier = Signature.getInstance(ecdsa(key), BC);
            verifier.initVerify(key);
            verifier.update(dtbs);
            return verifier.verify(rs2der(signature));
        }
        if (strict || signature.length > 2 * len) {
            return false;
        }
        // XXX: for cards that strip leading zeroes from r or s
        for (var i = Math.max(0, signature.length - len); i <= Math.min(len, signature.length); i++) {
            final var rs = new byte[2 * len];
            System.arraycopy(signature, 0, rs, len - i, i);
            System.arraycopy(signature, i, rs, 2 * len - (signature.length - i), signature.length - i);
            if (ecdsa_plain_verify(key, dtbs, rs, true)) {
                log.warn("ECDSA signature is {} bytes instead of {}", signature.length, 2 * len);
                return true;
            }
        }
        return false;
    }

    private static boolean inRange(final ECPublicKey key, final byte[] value) {
        final var v = new BigInteger(1, value);
        return v.signum() > 0 && v.compareTo(key.getParams().getOrder()) < 0;
    }

    // Get a public key from a PEM file, either public key or keypair
    public static PublicKey pem2PublicKey(final InputStream in) throws IOException {
        try (var pem = new PEMParser(new InputStreamReader(in, StandardCharsets.US_ASCII))) {
            final var ohh = pem.readObject();
            if (ohh instanceof PEMKeyPair kp) {
                return new JcaPEMKeyConverter().getKeyPair(kp).getPublic();
            } else if (ohh instanceof SubjectPublicKeyInfo spki) {
                return new JcaPEMKeyConverter().getPublicKey(spki);
            } else if (ohh instanceof X509CertificateHolder certHolder) {
                try {
                    return new JcaX509CertificateConverter().getCertificate(certHolder).getPublicKey();
                } catch (CertificateException ce) {
                    throw new IllegalArgumentException("Can not read PEM: " + ce.getMessage());
                }
            } else {
                throw new IllegalArgumentException("Can not read PEM");
            }
        }
    }

    // Get a private key from a PEM file, either private key or keypair
    public static PrivateKey pem2PrivateKey(final InputStream in) throws IOException {
        try (var pem = new PEMParser(new InputStreamReader(in, StandardCharsets.US_ASCII))) {
            final var ohh = pem.readObject();
            if (ohh instanceof PEMKeyPair kp) {
                return new JcaPEMKeyConverter().getKeyPair(kp).getPrivate();
            } else if (ohh instanceof PrivateKeyInfo pki) {
                return new JcaPEMKeyConverter().getPrivateKey(pki);
            } else {
                throw new IllegalArgumentException("Can not read PEM");
            }
        }
    }

    // Do shuffling as necessary
    static byte[] resize_des(final byte[] key, final int length) {
        return switch (length) {
            case 24 -> GPUtils.concatenate(Arrays.copyOf(key, 16), Arrays.copyOf(key, 8));
            case 8 -> Arrays.copyOf(key, 8);
            default -> throw new IllegalArgumentException("Invalid DES key length: " + length);
        };
    }

    public static byte[] rs2der(final byte[] rs) throws SignatureException {
        final var half = rs.length / 2;
        final var r = new BigInteger(1, Arrays.copyOf(rs, half));
        final var s = new BigInteger(1, Arrays.copyOfRange(rs, half, rs.length));
        try {
            return new DERSequence(new ASN1Encodable[] { new ASN1Integer(r), new ASN1Integer(s) }).getEncoded();
        } catch (IOException e) {
            throw new SignatureException("Could not convert R||S to DER: " + e.getMessage());
        }
    }

    // Convert DER to R||S
    public static byte[] der2rs(final byte[] der, final int len) throws SignatureException {
        try (var input = new ASN1InputStream(der)) {
            final var seq = (DLSequence) input.readObject();
            final var r = (ASN1Integer) seq.getObjectAt(0);
            final var s = (ASN1Integer) seq.getObjectAt(1);
            return GPUtils.concatenate(leftpad(r.getPositiveValue().toByteArray(), len), leftpad(s.getPositiveValue().toByteArray(), len));
        } catch (IOException e) {
            throw new SignatureException("Could not convert DER to R||S: " + e.getMessage());
        }
    }

    // Right-align byte array to the specified size, padding with 0 from left
    public static byte[] leftpad(final byte[] bytes, final int len) {
        if (bytes.length < len) {
            final byte[] nv = new byte[len];
            System.arraycopy(bytes, 0, nv, len - bytes.length, bytes.length);
            return nv;
        } else if (bytes.length > len) {
            final byte[] nv = new byte[len];
            System.arraycopy(bytes, bytes.length - len, nv, 0, len);
            return nv;
        }
        return bytes;
    }
}
