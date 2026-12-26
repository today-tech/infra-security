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
import java.util.List;
import java.util.Map;

import infra.util.Assert;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceCodeAuthenticationToken;
import infra.security.oauth2.server.authorization.web.OAuth2TokenEndpointFilter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.util.MultiValueMap;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * Attempts to extract a Device Access Token Request from {@link ServerHttpExchange} for
 * the OAuth 2.0 Device Authorization Grant and then converts it to an
 * {@link OAuth2DeviceCodeAuthenticationToken} used for authenticating the authorization
 * grant.
 *
 * @author Steve Riesenberg
 * @see AuthenticationConverter
 * @see OAuth2DeviceCodeAuthenticationToken
 * @see OAuth2TokenEndpointFilter
 */
public final class OAuth2DeviceCodeAuthenticationConverter implements AuthenticationConverter {

  @Override
  public @Nullable Authentication convert(ServerHttpExchange request) {
    MultiValueMap<String, String> parameters = request.getParameters();

    // grant_type (REQUIRED)
    String grantType = parameters.getFirst(OAuth2ParameterNames.GRANT_TYPE);
    if (!AuthorizationGrantType.DEVICE_CODE.getValue().equals(grantType)) {
      return null;
    }

    // device_code (REQUIRED)
    String deviceCode = parameters.getFirst(OAuth2ParameterNames.DEVICE_CODE);
    List<String> deviceCodeParams = parameters.get(OAuth2ParameterNames.DEVICE_CODE);
    if (!StringUtils.hasText(deviceCode) || deviceCodeParams == null || deviceCodeParams.size() != 1) {
      OAuth2EndpointUtils.throwError(OAuth2ErrorCodes.INVALID_REQUEST, OAuth2ParameterNames.DEVICE_CODE,
              OAuth2EndpointUtils.ACCESS_TOKEN_REQUEST_ERROR_URI);
    }
    Assert.notNull(deviceCode, "deviceCode is required");

    Map<String, Object> additionalParameters = new HashMap<>();
    parameters.forEach((key, value) -> {
      if (!key.equals(OAuth2ParameterNames.GRANT_TYPE) && !key.equals(OAuth2ParameterNames.CLIENT_ID)
              && !key.equals(OAuth2ParameterNames.DEVICE_CODE)) {
        additionalParameters.put(key, (value.size() == 1) ? value.get(0) : value.toArray(new String[0]));
      }
    });

    // Validate DPoP Proof HTTP Header (if available)
    OAuth2EndpointUtils.validateAndAddDPoPParametersIfAvailable(request, additionalParameters);

    Authentication clientPrincipal = SecurityContextHolder.getContext().getAuthentication();
    Assert.notNull(clientPrincipal, "clientPrincipal is required");

    return new OAuth2DeviceCodeAuthenticationToken(deviceCode, clientPrincipal, additionalParameters);
  }

}
