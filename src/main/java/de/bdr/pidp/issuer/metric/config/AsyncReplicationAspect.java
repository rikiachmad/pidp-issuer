/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.config;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.hibernate.Session;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.sql.Statement;

@Aspect
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class AsyncReplicationAspect {
    @PersistenceContext
    private EntityManager entityManager;

    @Around("@annotation(de.bdr.pidp.issuer.metric.config.TransactionalAsyncReplication)")
    public Object configureReplication(
        ProceedingJoinPoint joinPoint) throws Throwable {

        if (!TransactionSynchronizationManager
            .isActualTransactionActive()) {

            throw new IllegalStateException(
                "@AsyncReplication requires an active transaction"
            );
        }

        Session session = entityManager.unwrap(Session.class);

        session.doWork(connection -> {

            try (Statement statement =
                     connection.createStatement()) {

                statement.execute(
                    "SET LOCAL synchronous_commit = 'local'"
                );
            }
        });

        return joinPoint.proceed();
    }
}
