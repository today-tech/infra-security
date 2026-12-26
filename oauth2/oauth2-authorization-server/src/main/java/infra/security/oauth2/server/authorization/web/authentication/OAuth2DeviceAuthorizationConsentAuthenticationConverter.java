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
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationConsentAuthenticationToken;
import infra.security.oauth2.server.authorization.web.OAuth2DeviceVerificationEndpointFilter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.util.Assert;
import infra.util.MultiValueMap;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * Attempts to extract a Device Authorization Consent from {@link ServerHttpExchange} for
 * the OAuth 2.0 Device Authorization Grant and then converts it to an
 * {@link OAuth2DeviceAuthorizationConsentAuthenticationToken} used for authenticating the
 * request.
 *
 * @author Steve Riesenberg
 * @see AuthenticationConverter
 * @see OAuth2DeviceAuthorizationConsentAuthenticationToken
 * @see OAuth2DeviceVerificationEndpointFilter
 */
public final class OAuth2DeviceAuthorizationConsentAuthenticationConverter implements AuthenticationConverter {

  private static final String ERROR_URI = "https://datatracker.ietf.org/doc/html/rfc6749#section-5.2";

  private static final Authentication ANONYMOUS_AUTHENTICATION = new AnonymousAuthenticationToken("anonymous",
          "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

  @Override
  public @Nullable Authentication convert(ServerHttpExchange request) {
    if (HttpMethod.POST != request.getMethod() || request.getParameter(OAuth2ParameterNames.STATE) == null) {
      return null;
    }

    MultiValueMap<String, String> parameters = request.getParameters();

    String authorizationUri = request.getRequestURL().toString();

    // client_id (REQUIRED)
    String clientId = parameters.getFirst(OAuth2ParameterNames.CLIENT_ID);
    List<String> clientIdParams = parameters.get(OAuth2ParameterNames.CLIENT_ID);
    if (!StringUtils.hasText(clientId) || clientIdParams == null || clientIdParams.size() != 1) {
      OAuth2EndpointUtils.throwError(OAuth2ErrorCodes.INVALID_REQUEST, OAuth2ParameterNames.CLIENT_ID, ERROR_URI);
    }
    Assert.notNull(clientId, "clientId is required");

    Authentication principal = SecurityContextHolder.getContext().getAuthentication();
    if (principal == null) {
      principal = ANONYMOUS_AUTHENTICATION;
    }

    // user_code (REQUIRED)
    String userCode = parameters.getFirst(OAuth2ParameterNames.USER_CODE);
    List<String> userCodeParams = parameters.get(OAuth2ParameterNames.USER_CODE);
    if (userCode == null || !OAuth2EndpointUtils.validateUserCode(userCode) || userCodeParams == null
            || userCodeParams.size() != 1) {
      OAuth2EndpointUtils.throwError(OAuth2ErrorCodes.INVALID_REQUEST, OAuth2ParameterNames.USER_CODE, ERROR_URI);
    }
    Assert.notNull(userCode, "userCode is required");

    // state (REQUIRED)
    String state = parameters.getFirst(OAuth2ParameterNames.STATE);
    List<String> stateParams = parameters.get(OAuth2ParameterNames.STATE);
    if (!StringUtils.hasText(state) || stateParams == null || stateParams.size() != 1) {
      OAuth2EndpointUtils.throwError(OAuth2ErrorCodes.INVALID_REQUEST, OAuth2ParameterNames.STATE, ERROR_URI);
    }
    Assert.notNull(state, "state is required");

    // scope (OPTIONAL)
    Set<String> scopes = null;
    if (parameters.containsKey(OAuth2ParameterNames.SCOPE)) {
      scopes = new HashSet<>(parameters.get(OAuth2ParameterNames.SCOPE));
    }

    Map<String, Object> additionalParameters = new HashMap<>();
    parameters.forEach((key, value) -> {
      if (!key.equals(OAuth2ParameterNames.CLIENT_ID) && !key.equals(OAuth2ParameterNames.USER_CODE)
              && !key.equals(OAuth2ParameterNames.STATE) && !key.equals(OAuth2ParameterNames.SCOPE)) {
        additionalParameters.put(key, (value.size() == 1) ? value.get(0) : value.toArray(new String[0]));
      }
    });

    return new OAuth2DeviceAuthorizationConsentAuthenticationToken(authorizationUri, clientId, principal,
            OAuth2EndpointUtils.normalizeUserCode(userCode), state, scopes, additionalParameters);
  }

}
