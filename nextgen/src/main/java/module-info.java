// SPDX-FileCopyrightText: 2023 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

@SuppressWarnings("requires-automatic") // jopt-simple has no module-info
module gptool.nextgen {
    requires pro.javacard.globalplatform;
    requires pro.javacard.pace;
    requires pro.javacard.tlv;
    requires apdu4j.apdulette;

    requires apdu4j.prefs;
    requires apdu4j.pcsc;
    requires apdu4j.remote;
    requires jopt.simple;
    requires tools.jackson.core;
    requires tools.jackson.databind;
    requires tools.jackson.dataformat.cbor;
    requires org.bouncycastle.provider;
    requires org.bouncycastle.pkix;
    requires org.slf4j;

    provides pro.javacard.gp.ToolExtension
        with pro.javacard.gp.ng.GPToolNG;
}
