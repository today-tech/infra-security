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

package infra.security.oauth2.server.authorization.oidc.web.authentication;

import java.util.List;

import infra.http.HttpMethod;
import infra.http.converter.HttpMessageConverter;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.server.authorization.oidc.OidcClientRegistration;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcClientRegistrationAuthenticationToken;
import infra.security.oauth2.server.authorization.oidc.http.converter.OidcClientRegistrationHttpMessageConverter;
import infra.security.oauth2.server.authorization.oidc.web.OidcClientRegistrationEndpointFilter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.util.Assert;
import infra.util.MultiValueMap;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * Attempts to extract an OpenID Connect 1.0 Dynamic Client Registration (or Client Read)
 * Request from {@link ServerHttpExchange} and then converts to an
 * {@link OidcClientRegistrationAuthenticationToken} used for authenticating the request.
 *
 * @author Joe Grandja
 * @see AuthenticationConverter
 * @see OidcClientRegistrationAuthenticationToken
 * @see OidcClientRegistrationEndpointFilter
 */
public final class OidcClientRegistrationAuthenticationConverter implements AuthenticationConverter {

  private final HttpMessageConverter<OidcClientRegistration> clientRegistrationHttpMessageConverter = new OidcClientRegistrationHttpMessageConverter();

  @Override
  public Authentication convert(ServerHttpExchange request) {
    Authentication principal = SecurityContextHolder.getContext().getAuthentication();
    Assert.notNull(principal, "current principal is required");

    if (HttpMethod.POST == request.getMethod()) {
      OidcClientRegistration clientRegistration;
      try {
        clientRegistration = this.clientRegistrationHttpMessageConverter.read(OidcClientRegistration.class, request);
      }
      catch (Exception ex) {
        OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST,
                "OpenID Client Registration Error: " + ex.getMessage(),
                "https://openid.net/specs/openid-connect-registration-1_0.html#RegistrationError");
        throw new OAuth2AuthenticationException(error, ex);
      }
      return new OidcClientRegistrationAuthenticationToken(principal, clientRegistration);
    }

    MultiValueMap<String, String> parameters = OAuth2EndpointUtils.getQueryParameters(request);

    // client_id (REQUIRED)
    String clientId = parameters.getFirst(OAuth2ParameterNames.CLIENT_ID);
    List<String> clientIdParameters = parameters.get(OAuth2ParameterNames.CLIENT_ID);
    if (!StringUtils.hasText(clientId) || clientIdParameters == null || clientIdParameters.size() != 1) {
      throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_REQUEST);
    }

    return new OidcClientRegistrationAuthenticationToken(principal, clientId);
  }

}
