// SPDX-FileCopyrightText: 2024 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp;

import pro.javacard.capfile.AID;

import javax.crypto.SecretKey;
import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;

@FunctionalInterface
public interface ReceiptVerifier {

    boolean verify(Receipt receipt);

    static ReceiptVerifier forKey(final Key key, final boolean strict) {
        if (key instanceof RSAPublicKey rsa) {
            return new RSAReceiptVerifier(rsa);
        } else if (key instanceof ECPublicKey ec) {
            return new ECReceiptVerifier(ec, strict);
        } else if (key instanceof SecretKey secret && "AES".equals(secret.getAlgorithm())) {
            return new AESReceiptVerifier(secret.getEncoded());
        } else if (key instanceof SecretKey secret && "DESede".equals(secret.getAlgorithm())) {
            return new DESReceiptVerifier(secret.getEncoded());
        } else {
            throw new IllegalArgumentException("Unsupported key type for receipts: " + key.getAlgorithm());
        }
    }

    class AESReceiptVerifier implements ReceiptVerifier {
        private final byte[] aes_key;

        public AESReceiptVerifier(final byte[] aesKey) {
            aes_key = aesKey.clone();
        }

        @Override
        public boolean verify(final Receipt receipt) {
            return Arrays.equals(GPCrypto.aes_cmac(aes_key, receipt.data(), 128), receipt.signature());
        }
    }

    class DESReceiptVerifier implements ReceiptVerifier {
        private final byte[] des_key;

        public DESReceiptVerifier(final byte[] desKey) {
            des_key = desKey.clone();
        }

        @Override
        public boolean verify(final Receipt receipt) {
            return Arrays.equals(GPCrypto.mac_des_3des(des_key, receipt.data(), new byte[8]), receipt.signature());
        }
    }

    class RSAReceiptVerifier implements ReceiptVerifier {
        private final RSAPublicKey publicKey;

        public RSAReceiptVerifier(final RSAPublicKey publicKey) {
            this.publicKey = publicKey;
        }

        @Override
        public boolean verify(final Receipt receipt) {
            try {
                return GPCrypto.rsa_verify(publicKey, receipt.data(), receipt.signature());
            } catch (GeneralSecurityException e) {
                throw new GPException("Can not verify receipt: " + e.getMessage(), e);
            }
        }
    }

    class ECReceiptVerifier implements ReceiptVerifier {
        private final ECPublicKey publicKey;
        private final boolean strict;

        public ECReceiptVerifier(final ECPublicKey publicKey, final boolean strict) {
            this.publicKey = publicKey;
            this.strict = strict;
        }

        @Override
        public boolean verify(final Receipt receipt) {
            try {
                return GPCrypto.ecdsa_plain_verify(publicKey, receipt.data(), receipt.signature(), strict);
            } catch (GeneralSecurityException e) {
                throw new GPException("Can not verify receipt: " + e.getMessage(), e);
            }
        }
    }

    // Context data generators for different operatings and receipt types.
    static byte[] load(final AID pkg, final AID sd) {
        final var baos = new ByteArrayOutputStream();
        baos.write(pkg.getLength());
        baos.writeBytes(pkg.getBytes());
        baos.write(sd.getLength());
        baos.writeBytes(sd.getBytes());
        return baos.toByteArray();
    }

    static byte[] install_make_selectable(final AID pkg, final AID instance) {
        final var baos = new ByteArrayOutputStream();
        baos.write(pkg.getLength());
        baos.writeBytes(pkg.getBytes());
        baos.write(instance.getLength());
        baos.writeBytes(instance.getBytes());
        return baos.toByteArray();
    }

    static byte[] extradite(final AID from, final AID what, final AID to) {
        final var baos = new ByteArrayOutputStream();
        baos.write(from.getLength());
        baos.writeBytes(from.getBytes());
        baos.write(what.getLength());
        baos.writeBytes(what.getBytes());
        baos.write(to.getLength());
        baos.writeBytes(to.getBytes());
        return baos.toByteArray();
    }

    static byte[] delete(final AID what) {
        final var baos = new ByteArrayOutputStream();
        baos.write(what.getLength());
        baos.writeBytes(what.getBytes());
        return baos.toByteArray();
    }

    class ReceiptVerificationException extends RuntimeException {
        private static final long serialVersionUID = -453299698747234135L;

        public ReceiptVerificationException(final String message) {
            super(message);
        }
    }
    // TODO: registry update
    // TODO: Combined Load, Install and Make Selectable
}
