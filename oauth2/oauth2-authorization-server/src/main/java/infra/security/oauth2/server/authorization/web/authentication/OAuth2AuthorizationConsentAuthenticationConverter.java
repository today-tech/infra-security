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

package infra.security.oauth2.server.authorization.web.authentication;

import org.jspecify.annotations.Nullable;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import infra.http.HttpMethod;
import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.endpoint.PkceParameterNames;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationToken;
import infra.security.oauth2.server.authorization.web.OAuth2AuthorizationEndpointFilter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.Assert;
import infra.util.MultiValueMap;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * Attempts to extract an Authorization Consent from {@link ServerHttpExchange} for the
 * OAuth 2.0 Authorization Code Grant and then converts it to an
 * {@link OAuth2AuthorizationConsentAuthenticationToken} used for authenticating the
 * request.
 *
 * @author Joe Grandja
 * @see AuthenticationConverter
 * @see OAuth2AuthorizationConsentAuthenticationToken
 * @see OAuth2AuthorizationEndpointFilter
 */
public final class OAuth2AuthorizationConsentAuthenticationConverter implements AuthenticationConverter {

  private static final String DEFAULT_ERROR_URI = "https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1";

  private static final Authentication ANONYMOUS_AUTHENTICATION = new AnonymousAuthenticationToken("anonymous",
          "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

  private final RequestMatcher requestMatcher = createDefaultRequestMatcher();

  @Override
  public @Nullable Authentication convert(ServerHttpExchange request) {
    if (!this.requestMatcher.matches(request)) {
      return null;
    }

    MultiValueMap<String, String> parameters = request.getParameters();

    String authorizationUri = request.getRequestURL().toString();

    // client_id (REQUIRED)
    String clientId = parameters.getFirst(OAuth2ParameterNames.CLIENT_ID);
    List<String> clientIdParams = parameters.get(OAuth2ParameterNames.CLIENT_ID);
    if (!StringUtils.hasText(clientId) || clientIdParams == null || clientIdParams.size() != 1) {
      throwError(OAuth2ErrorCodes.INVALID_REQUEST, OAuth2ParameterNames.CLIENT_ID);
    }
    Assert.notNull(clientId, "clientId is required");

    Authentication principal = SecurityContextHolder.getContext().getAuthentication();
    if (principal == null) {
      principal = ANONYMOUS_AUTHENTICATION;
    }

    // state (REQUIRED)
    String state = parameters.getFirst(OAuth2ParameterNames.STATE);
    List<String> stateParams = parameters.get(OAuth2ParameterNames.STATE);
    if (!StringUtils.hasText(state) || stateParams == null || stateParams.size() != 1) {
      throwError(OAuth2ErrorCodes.INVALID_REQUEST, OAuth2ParameterNames.STATE);
    }
    Assert.notNull(state, "state is required");

    // scope (OPTIONAL)
    Set<String> scopes = null;
    if (parameters.containsKey(OAuth2ParameterNames.SCOPE)) {
      scopes = new HashSet<>(parameters.get(OAuth2ParameterNames.SCOPE));
    }

    Map<String, Object> additionalParameters = new HashMap<>();
    parameters.forEach((key, value) -> {
      if (!key.equals(OAuth2ParameterNames.CLIENT_ID) && !key.equals(OAuth2ParameterNames.STATE)
              && !key.equals(OAuth2ParameterNames.SCOPE)) {
        additionalParameters.put(key, (value.size() == 1) ? value.get(0) : value.toArray(new String[0]));
      }
    });

    return new OAuth2AuthorizationConsentAuthenticationToken(authorizationUri, clientId, principal, state, scopes,
            additionalParameters);
  }

  static RequestMatcher createDefaultRequestMatcher() {
    return (request) -> HttpMethod.POST == request.getMethod()
            && request.getParameter(OAuth2ParameterNames.RESPONSE_TYPE) == null
            && request.getParameter(OAuth2ParameterNames.REQUEST_URI) == null
            && request.getParameter(OAuth2ParameterNames.REDIRECT_URI) == null
            && request.getParameter(PkceParameterNames.CODE_CHALLENGE) == null
            && request.getParameter(PkceParameterNames.CODE_CHALLENGE_METHOD) == null;
  }

  private static void throwError(String errorCode, String parameterName) {
    OAuth2Error error = new OAuth2Error(errorCode, "OAuth 2.0 Parameter: " + parameterName, DEFAULT_ERROR_URI);
    throw new OAuth2AuthorizationCodeRequestAuthenticationException(error, null);
  }

}
