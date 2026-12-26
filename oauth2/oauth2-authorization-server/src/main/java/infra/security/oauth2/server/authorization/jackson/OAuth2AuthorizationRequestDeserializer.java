/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.oauth2.server.authorization.jackson;

import org.jspecify.annotations.Nullable;

import java.util.Collections;
import java.util.Map;

import infra.util.Assert;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest.Builder;
import tools.jackson.core.JsonParser;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;
import tools.jackson.databind.exc.InvalidFormatException;

/**
 * A {@code JsonDeserializer} for {@link OAuth2AuthorizationRequest}.
 *
 * @author Joe Grandja
 * @see OAuth2AuthorizationRequest
 * @see OAuth2AuthorizationRequestMixin
 */
final class OAuth2AuthorizationRequestDeserializer extends ValueDeserializer<OAuth2AuthorizationRequest> {

  @Override
  public OAuth2AuthorizationRequest deserialize(JsonParser parser, DeserializationContext context) {
    JsonNode root = context.readTree(parser);
    return deserialize(parser, context, root);
  }

  private OAuth2AuthorizationRequest deserialize(JsonParser parser, DeserializationContext context, JsonNode root) {
    AuthorizationGrantType authorizationGrantType = convertAuthorizationGrantType(
            JsonNodeUtils.findObjectNode(root, "authorizationGrantType"));
    Assert.notNull(authorizationGrantType, "authorizationGrantType is required");
    Builder builder = getBuilder(parser, authorizationGrantType);
    String authorizationUri = JsonNodeUtils.findStringValue(root, "authorizationUri");
    Assert.notNull(authorizationUri, "authorizationUri is required");
    builder.authorizationUri(authorizationUri);
    String clientId = JsonNodeUtils.findStringValue(root, "clientId");
    Assert.notNull(clientId, "clientId is required");
    builder.clientId(clientId);
    builder.redirectUri(JsonNodeUtils.findStringValue(root, "redirectUri"));
    builder.scopes(JsonNodeUtils.findValue(root, "scopes", JsonNodeUtils.STRING_SET, context));
    builder.state(JsonNodeUtils.findStringValue(root, "state"));
    Map<String, Object> additionalParameters = JsonNodeUtils.findValue(root, "additionalParameters",
            JsonNodeUtils.STRING_OBJECT_MAP, context);
    builder.additionalParameters((additionalParameters != null) ? additionalParameters : Collections.emptyMap());
    String authorizationRequestUri = JsonNodeUtils.findStringValue(root, "authorizationRequestUri");
    if (authorizationRequestUri != null) {
      builder.authorizationRequestUri(authorizationRequestUri);
    }
    Map<String, Object> attributes = JsonNodeUtils.findValue(root, "attributes", JsonNodeUtils.STRING_OBJECT_MAP,
            context);
    builder.attributes((attributes != null) ? attributes : Collections.emptyMap());
    return builder.build();
  }

  private Builder getBuilder(JsonParser parser, AuthorizationGrantType authorizationGrantType) {
    if (AuthorizationGrantType.AUTHORIZATION_CODE.equals(authorizationGrantType)) {
      return OAuth2AuthorizationRequest.authorizationCode();
    }
    throw new InvalidFormatException(parser, "Invalid authorizationGrantType", authorizationGrantType,
            AuthorizationGrantType.class);
  }

  private static @Nullable AuthorizationGrantType convertAuthorizationGrantType(@Nullable JsonNode jsonNode) {
    if (jsonNode == null) {
      return null;
    }
    String value = JsonNodeUtils.findStringValue(jsonNode, "value");
    if (AuthorizationGrantType.AUTHORIZATION_CODE.getValue().equalsIgnoreCase(value)) {
      return AuthorizationGrantType.AUTHORIZATION_CODE;
    }
    return null;
  }

}
