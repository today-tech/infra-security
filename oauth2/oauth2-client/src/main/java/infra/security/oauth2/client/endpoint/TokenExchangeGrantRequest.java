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

package infra.security.oauth2.client.endpoint;

import org.jspecify.annotations.Nullable;
import infra.util.Assert;
import infra.util.CollectionUtils;
import infra.util.LinkedMultiValueMap;
import infra.util.MultiValueMap;
import infra.util.StringUtils;

import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.OAuth2Token;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.jwt.Jwt;

/**
 * A Token Exchange Grant request that holds the {@link OAuth2Token subject token} and
 * optional {@link OAuth2Token actor token}.
 *
 * @author Steve Riesenberg
 * @see AbstractOAuth2AuthorizationGrantRequest
 * @see ClientRegistration
 * @see OAuth2Token
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc8693#section-1.1">Section
 * 1.1 Delegation vs. Impersonation Semantics</a>
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc8693#section-2.1">Section
 * 2.1 Request</a>
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc8693#section-2.2">Section
 * 2.2 Response</a>
 */
public class TokenExchangeGrantRequest extends AbstractOAuth2AuthorizationGrantRequest {

  private static final String ACCESS_TOKEN_TYPE_VALUE = "urn:ietf:params:oauth:token-type:access_token";

  private static final String JWT_TOKEN_TYPE_VALUE = "urn:ietf:params:oauth:token-type:jwt";

  private final OAuth2Token subjectToken;

  private final @Nullable OAuth2Token actorToken;

  /**
   * Constructs a {@code TokenExchangeGrantRequest} using the provided parameters.
   *
   * @param clientRegistration the client registration
   * @param subjectToken the subject token
   * @param actorToken the actor token
   */
  public TokenExchangeGrantRequest(ClientRegistration clientRegistration, OAuth2Token subjectToken,
          @Nullable OAuth2Token actorToken) {
    super(AuthorizationGrantType.TOKEN_EXCHANGE, clientRegistration);
    Assert.isTrue(AuthorizationGrantType.TOKEN_EXCHANGE.equals(clientRegistration.getAuthorizationGrantType()),
            "clientRegistration.authorizationGrantType must be AuthorizationGrantType.TOKEN_EXCHANGE");
    Assert.notNull(subjectToken, "subjectToken is required");
    this.subjectToken = subjectToken;
    this.actorToken = actorToken;
  }

  /**
   * Returns the {@link OAuth2Token subject token}.
   *
   * @return the {@link OAuth2Token subject token}
   */
  public OAuth2Token getSubjectToken() {
    return this.subjectToken;
  }

  /**
   * Returns the {@link OAuth2Token actor token}.
   *
   * @return the {@link OAuth2Token actor token}, or {@code null} if not present
   */
  public @Nullable OAuth2Token getActorToken() {
    return this.actorToken;
  }

  /**
   * Populate default parameters for the Token Exchange Grant.
   *
   * @param grantRequest the authorization grant request
   * @return a {@link MultiValueMap} of the parameters used in the OAuth 2.0 Access
   * Token Request body
   */
  static MultiValueMap<String, String> defaultParameters(TokenExchangeGrantRequest grantRequest) {
    ClientRegistration clientRegistration = grantRequest.getClientRegistration();
    MultiValueMap<String, String> parameters = new LinkedMultiValueMap<>();
    if (CollectionUtils.isNotEmpty(clientRegistration.getScopes())) {
      parameters.set(OAuth2ParameterNames.SCOPE,
              StringUtils.collectionToDelimitedString(clientRegistration.getScopes(), " "));
    }
    parameters.set(OAuth2ParameterNames.REQUESTED_TOKEN_TYPE, ACCESS_TOKEN_TYPE_VALUE);
    OAuth2Token subjectToken = grantRequest.getSubjectToken();
    parameters.set(OAuth2ParameterNames.SUBJECT_TOKEN, subjectToken.getTokenValue());
    parameters.set(OAuth2ParameterNames.SUBJECT_TOKEN_TYPE, tokenType(subjectToken));
    OAuth2Token actorToken = grantRequest.getActorToken();
    if (actorToken != null) {
      parameters.set(OAuth2ParameterNames.ACTOR_TOKEN, actorToken.getTokenValue());
      parameters.set(OAuth2ParameterNames.ACTOR_TOKEN_TYPE, tokenType(actorToken));
    }
    return parameters;
  }

  private static String tokenType(OAuth2Token token) {
    return (token instanceof Jwt) ? JWT_TOKEN_TYPE_VALUE : ACCESS_TOKEN_TYPE_VALUE;
  }

}
