// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import pro.javacard.capfile.CAPFile;

import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.interfaces.ECKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;

public final class DAPSigner {

    private static final Logger log = LoggerFactory.getLogger(DAPSigner.class);

    private DAPSigner() {}

    public static GPData.LFDBH hash(final Key key) {
        if (key instanceof ECKey ec) {
            return GPData.LFDBH.valueOf(GPCurve.of(ec).digest().replace("-", ""));
        } else if ("AES".equals(key.getAlgorithm())) {
            return switch (key.getEncoded().length) {
                case 24 -> GPData.LFDBH.SHA384;
                case 32 -> GPData.LFDBH.SHA512;
                default -> GPData.LFDBH.SHA256;
            };
        }
        return GPData.LFDBH.SHA256;
    }

    public static byte[] sign(final CAPFile cap, final Key key, final GPData.LFDBH hash) throws GeneralSecurityException {
        final var dtbs = cap.getLoadFileDataHash(hash.algo);
        if (key instanceof RSAPrivateKey rsa) {
            log.info("Signing DAP with {} RSA and {}", rsa.getModulus().bitLength(), hash);
            return GPCrypto.rsa_sign(rsa, dtbs);
        } else if (key instanceof ECPrivateKey ec) {
            log.info("Signing DAP with {} and {}", GPCurve.of(ec), hash);
            // B.4.3 ECDSA of GPC 2.3.1
            return GPCrypto.ecdsa_plain(ec, dtbs);
        } else if (key instanceof SecretKey secret && "AES".equals(secret.getAlgorithm())) {
            log.info("Signing DAP with {} bit AES and {}", secret.getEncoded().length * 8, hash);
            return GPCrypto.aes_cmac(secret, dtbs, 128);
        } else if (key instanceof SecretKey secret && "DESede".equals(secret.getAlgorithm())) {
            log.info("Signing DAP with 3DES and {}", hash);
            return GPCrypto.mac_des_3des(secret.getEncoded(), dtbs, new byte[8]);
        }
        throw new IllegalArgumentException("Unsupported DAP key: " + key.getAlgorithm());
    }
}
