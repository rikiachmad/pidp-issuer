/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.crypto.hsm;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(properties = {
    "hsm.enabled=true",
    "hsm.connection-pool.enabled=true",
    "hsm.connection-pool.config.max-total=4",
    "hsm.connection-pool.config.max-wait-duration=10s"
})
class HSMConnectionPoolConcurrencyITest {

    private static final int CONCURRENCY = 4;
    private static final long HOLD_CONNECTION_MS = 100;

    @Autowired
    @Qualifier("hsmAuthenticationIssuance")
    private HSMConnectionProvider hsmAuthenticationIssuance;

    @Test
    void providerShouldBePoolWhenEnabled() {
        assertThat(hsmAuthenticationIssuance)
            .isInstanceOf(HSMPoolConnectionProvider.class);
    }

    @Test
    @SuppressWarnings("java:S2925") // minimal sleep in necessary for the test
    void concurrentExecutions_ShouldBorrowMultipleConnections_AndAllSucceed() throws Exception {
        // Tracks how many connections are borrowed at the same time.
        var inFlight = new AtomicInteger();
        var maxConcurrent = new AtomicInteger();

        try (var executor = Executors.newFixedThreadPool(CONCURRENCY)) {
            var start = new CountDownLatch(CONCURRENCY);
            List<Future<Integer>> futures = new ArrayList<>();

            for (int i = 0; i < CONCURRENCY; i++) {
                futures.add(executor.submit(() -> {
                    start.countDown();
                    start.await(); // release all threads at once (when the last countDown gets hit)

                    return hsmAuthenticationIssuance.execute(cxi -> {
                        int current = inFlight.incrementAndGet();
                        maxConcurrent.accumulateAndGet(current, Math::max);
                        try {
                            // Hold the connection briefly so all tasks overlap
                            Thread.sleep(HOLD_CONNECTION_MS);
                            int authState = cxi.getAuthState();
                            assertThat(authState)
                                .as("Borrowed connection must be authenticated")
                                .isNotZero();
                            return authState;
                        } catch (InterruptedException e) {
                            throw new RuntimeException(e);
                        } finally {
                            inFlight.decrementAndGet();
                        }
                    });
                }));
            }

            for (var future : futures) {
                assertThat(future.get(10, TimeUnit.SECONDS))
                    .as("Each concurrent execution must succeed")
                    .isNotZero();
            }
        }

        assertThat(maxConcurrent.get())
            .as("More than one HSM connection must be used concurrently by the pool")
            .isGreaterThan(1);
    }
}
