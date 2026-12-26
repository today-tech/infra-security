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

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import infra.util.Assert;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationRequestAuthenticationToken;
import infra.security.oauth2.server.authorization.web.OAuth2DeviceAuthorizationEndpointFilter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.util.MultiValueMap;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * Attempts to extract a Device Authorization Request from {@link ServerHttpExchange} for
 * the OAuth 2.0 Device Authorization Grant and then converts it to an
 * {@link OAuth2DeviceAuthorizationRequestAuthenticationToken} used for authenticating the
 * request.
 *
 * @author Steve Riesenberg
 * @see AuthenticationConverter
 * @see OAuth2DeviceAuthorizationRequestAuthenticationToken
 * @see OAuth2DeviceAuthorizationEndpointFilter
 */
public final class OAuth2DeviceAuthorizationRequestAuthenticationConverter implements AuthenticationConverter {

  private static final String ERROR_URI = "https://datatracker.ietf.org/doc/html/rfc8628#section-3.1";

  @Override
  public @Nullable Authentication convert(ServerHttpExchange request) {
    MultiValueMap<String, String> parameters = request.getParameters();

    String authorizationUri = request.getRequestURL().toString();

    // scope (OPTIONAL)
    String scope = parameters.getFirst(OAuth2ParameterNames.SCOPE);
    List<String> scopeParams = parameters.get(OAuth2ParameterNames.SCOPE);
    if (StringUtils.hasText(scope) && scopeParams != null && scopeParams.size() != 1) {
      OAuth2EndpointUtils.throwError(OAuth2ErrorCodes.INVALID_REQUEST, OAuth2ParameterNames.SCOPE, ERROR_URI);
    }
    Set<String> requestedScopes = null;
    if (StringUtils.hasText(scope)) {
      requestedScopes = new HashSet<>(Arrays.asList(StringUtils.delimitedListToStringArray(scope, " ")));
    }

    Map<String, Object> additionalParameters = new HashMap<>();
    parameters.forEach((key, value) -> {
      if (!key.equals(OAuth2ParameterNames.CLIENT_ID) && !key.equals(OAuth2ParameterNames.SCOPE)) {
        additionalParameters.put(key, (value.size() == 1) ? value.get(0) : value.toArray(new String[0]));
      }
    });

    Authentication clientPrincipal = SecurityContextHolder.getContext().getAuthentication();
    Assert.notNull(clientPrincipal, "clientPrincipal is required");

    return new OAuth2DeviceAuthorizationRequestAuthenticationToken(clientPrincipal, authorizationUri,
            requestedScopes, additionalParameters);
  }

}
