/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.crypto.hsm;

import CryptoServerAPI.CryptoServerException;
import CryptoServerCXI.CryptoServerCXI;
import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.util.Objects;

interface HSMConnectionProvider extends AutoCloseable {

    @Nullable
    <T> T executeNullable(HSMFunction<T> action) throws CryptoServerException, IOException;

    default <T> T execute(HSMFunction<T> action) throws CryptoServerException, IOException {
        return Objects.requireNonNull(executeNullable(action));
    }

    String getGroup();

    @FunctionalInterface
    interface HSMFunction<T> {
        @Nullable
        T executeWithConnection(CryptoServerCXI connection) throws CryptoServerException, IOException;
    }
}
