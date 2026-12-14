/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof.requests;

import tools.jackson.core.JsonParser;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;
import tools.jackson.databind.exc.InvalidDefinitionException;
import tools.jackson.databind.type.SimpleType;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

public class CustomProofsDeserializer extends ValueDeserializer<List<Proof>> {
    @Override
    public List<Proof> deserialize(JsonParser parser, DeserializationContext ctx) {
        List<Proof> proofCollection = new ArrayList<>();
        JsonNode root = ctx.readTree(parser);

        Iterator<Map.Entry<String, JsonNode>> fields = root.properties().iterator();
        if (!fields.hasNext()) {
            throw InvalidDefinitionException.from(parser, "proof_type is empty or invalid", SimpleType.constructUnsafe(Proof.class));
        }
        Map.Entry<String, JsonNode> entry = fields.next();
        if (fields.hasNext()) {
            throw InvalidDefinitionException.from(parser, "proof_type is empty or invalid", SimpleType.constructUnsafe(Proof.class));
        }

        String proofTypeKey = entry.getKey();
        JsonNode proofsNode = entry.getValue();

        if (!proofsNode.isArray()) {
            throw InvalidDefinitionException.from(parser, "proof_type value needs to be an array", SimpleType.constructUnsafe(Proof.class));
        }

        for (JsonNode proofNode : proofsNode) {
            String proofValue = proofNode.asString();
            try {
                Proof proof = ProofFactory.create(proofTypeKey, proofValue);
                proofCollection.add(proof);
            } catch (IllegalArgumentException e) {
                throw new ProofParseException("Binding key proof could not be parsed", e);
            }
        }
        return proofCollection;
    }
}
