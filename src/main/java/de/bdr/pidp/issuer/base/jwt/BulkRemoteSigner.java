/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.impl.AlgorithmSupportMessage;
import com.nimbusds.jose.crypto.impl.BaseJWSProvider;
import com.nimbusds.jose.util.Base64URL;
import org.jspecify.annotations.Nullable;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import java.util.stream.IntStream;

/**
 * This signer is stateful so it should be instantiated per signing operation
 */
public class BulkRemoteSigner extends BaseJWSProvider implements JWSSigner {

    final Function<List<byte[]>, List<Base64URL>> remoteSignFunction;
    @Nullable
    private Map<String, Base64URL> signatures;

    /**
     * @param remoteSignFunction provides the hashes that are to be signed, the order MUST be maintained
     */
    public BulkRemoteSigner(Set<JWSAlgorithm> algs, Function<List<byte[]>, List<Base64URL>> remoteSignFunction) {
        super(algs);
        this.remoteSignFunction = remoteSignFunction;
    }

    /**
     * @param remoteSignFunction provides the hashes that are to be signed, the order MUST be maintained
     */
    public BulkRemoteSigner(Set<JWSAlgorithm> algs, UnaryOperator<List<byte[]>> remoteSignFunction) {
        this(algs, remoteSignFunction.andThen(s -> s.stream().map(Base64URL::encode).toList()));
    }

    public void prepare(List<JWSObject> objects) throws JOSEException {
        var signingInput = objects.stream().map(JWSObject::getSigningInput).toList();
        var signed = remoteSignFunction.apply(signingInput);
        if (signed.size() != signingInput.size()) {
            throw new JOSEException("Unexpected amount of signatures have been derived");
        }
        this.signatures = IntStream.range(0, signingInput.size()).collect(
            HashMap::new,
            (m, i) -> m.put(new String(signingInput.get(i)), signed.get(i)),
            HashMap::putAll);
    }

    @Override
    public Base64URL sign(JWSHeader header, byte[] signingInput) throws JOSEException {
        JWSAlgorithm alg = header.getAlgorithm();
        if (!this.supportedJWSAlgorithms().contains(alg)) {
            throw new JOSEException(AlgorithmSupportMessage.unsupportedJWSAlgorithm(alg, this.supportedJWSAlgorithms()));
        }
        if (signatures == null) {
            throw new IllegalStateException("Signatures must be batch derived first");
        }
        var signature = signatures.get(new String(signingInput));
        if (signature == null) {
            throw new IllegalArgumentException("Signature for provided input not found");
        }

        return signature;
    }
}
