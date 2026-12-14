/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.openid4vci.observability;

import de.bdr.pidp.issuer.issuance.openid4vci.exception.UnknownCredentialConfigurationException;
import de.bdr.pidp.issuer.issuance.openid4vci.service.domain.CredentialRequest;
import org.aspectj.lang.annotation.AfterReturning;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.annotation.Before;
import org.jspecify.annotations.NullMarked;
import org.springframework.stereotype.Component;

@NullMarked
@Aspect
@Component
public class CredentialConfigurationMetricAspect {

    private final CredentialConfigurationMetricMonitor credentialConfigurationMetricMonitor;

    public CredentialConfigurationMetricAspect(CredentialConfigurationMetricMonitor credentialConfigurationMetricMonitor) {
        this.credentialConfigurationMetricMonitor = credentialConfigurationMetricMonitor;
    }

    @AfterReturning(pointcut = "execution(de.bdr.pidp.issuer.issuance.openid4vci.service.domain.CredentialRequest.CredentialRequestBody de.bdr.pidp.issuer.issuance.openid4vci.service.CredentialRequestParser.parse(..))",
        returning = "result")
    public void logCredentialConfig(CredentialRequest.CredentialRequestBody result) {
        credentialConfigurationMetricMonitor.recordUsage(result.getCredentialConfigurationID());
    }

    @Before("execution(* de.bdr.pidp.issuer.issuance.openid4vci.in.OpenID4VCIExceptionHandler.handleUnknownCredentialConfigurationException(..)) && args(exception)")
    public void logCredentialConfigurationId(UnknownCredentialConfigurationException exception) {
        credentialConfigurationMetricMonitor.recordUsage(exception.getCredentialConfigurationId());
    }
}
