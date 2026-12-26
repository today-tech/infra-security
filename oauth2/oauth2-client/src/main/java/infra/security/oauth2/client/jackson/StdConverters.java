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

package infra.security.oauth2.client.jackson;

import org.jspecify.annotations.Nullable;
import infra.util.Assert;

import infra.security.oauth2.core.AuthenticationMethod;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.OAuth2AccessToken;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.util.StdConverter;

/**
 * {@code StdConverter} implementations.
 *
 * @author Sebastien Deleuze
 * @author Joe Grandja
 */
abstract class StdConverters {

  static final class AccessTokenTypeConverter extends StdConverter<JsonNode, OAuth2AccessToken.TokenType> {

    @Override
    public OAuth2AccessToken.@Nullable TokenType convert(JsonNode jsonNode) {
      String value = JsonNodeUtils.findStringValue(jsonNode, "value");
      if (value != null && OAuth2AccessToken.TokenType.BEARER.getValue().equalsIgnoreCase(value)) {
        return OAuth2AccessToken.TokenType.BEARER;
      }
      return null;
    }

  }

  static final class ClientAuthenticationMethodConverter extends StdConverter<JsonNode, ClientAuthenticationMethod> {

    @Override
    public ClientAuthenticationMethod convert(JsonNode jsonNode) {
      String value = JsonNodeUtils.findStringValue(jsonNode, "value");
      Assert.hasText(value, "value cannot be null or empty");
      return ClientAuthenticationMethod.valueOf(value);
    }

  }

  static final class AuthorizationGrantTypeConverter extends StdConverter<JsonNode, AuthorizationGrantType> {

    @Override
    public AuthorizationGrantType convert(JsonNode jsonNode) {
      String value = JsonNodeUtils.findStringValue(jsonNode, "value");
      Assert.hasText(value, "value cannot be null or empty");
      if (AuthorizationGrantType.AUTHORIZATION_CODE.getValue().equalsIgnoreCase(value)) {
        return AuthorizationGrantType.AUTHORIZATION_CODE;
      }
      if (AuthorizationGrantType.CLIENT_CREDENTIALS.getValue().equalsIgnoreCase(value)) {
        return AuthorizationGrantType.CLIENT_CREDENTIALS;
      }
      return new AuthorizationGrantType(value);
    }

  }

  static final class AuthenticationMethodConverter extends StdConverter<JsonNode, AuthenticationMethod> {

    @Override
    public @Nullable AuthenticationMethod convert(JsonNode jsonNode) {
      String value = JsonNodeUtils.findStringValue(jsonNode, "value");
      if (value != null && AuthenticationMethod.HEADER.getValue().equalsIgnoreCase(value)) {
        return AuthenticationMethod.HEADER;
      }
      if (value != null && AuthenticationMethod.FORM.getValue().equalsIgnoreCase(value)) {
        return AuthenticationMethod.FORM;
      }
      if (value != null && AuthenticationMethod.QUERY.getValue().equalsIgnoreCase(value)) {
        return AuthenticationMethod.QUERY;
      }
      return null;
    }

  }

}
