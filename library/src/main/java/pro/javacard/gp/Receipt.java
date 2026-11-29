// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp;

import apdu4j.core.ResponseAPDU;
import pro.javacard.tlv.LV;

import java.util.List;

public record Receipt(ResponseAPDU response, byte[] context) {

    public Receipt {
        context = context.clone();
    }

    @Override
    public byte[] context() {
        return context.clone();
    }

    public boolean isPresent() {
        final var data = response.getData();
        return data.length > 0 && data[0] != 0x00;
    }

    public byte[] signature() {
        return isPresent() ? confirmation().get(0) : new byte[0];
    }

    public byte[] data() {
        final var fields = isPresent() ? confirmation() : List.<byte[]>of();
        return GPUtils.concatenate(LV.encode(fields.stream().skip(1).toArray(byte[][]::new)), context);
    }

    private List<byte[]> confirmation() {
        try {
            return LV.parse(LV.parse(response.getData()).get(0));
        } catch (IllegalArgumentException e) {
            throw new GPDataException("Invalid receipt", response.getData());
        }
    }
}
