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

import infra.http.converter.HttpMessageConverter;

import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.server.authorization.OAuth2ClientRegistration;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationToken;
import infra.security.oauth2.server.authorization.http.converter.OAuth2ClientRegistrationHttpMessageConverter;
import infra.security.oauth2.server.authorization.web.OAuth2ClientRegistrationEndpointFilter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.web.ServerHttpExchange;

/**
 * Attempts to extract an OAuth 2.0 Dynamic Client Registration Request from
 * {@link ServerHttpExchange} and then converts to an
 * {@link OAuth2ClientRegistrationAuthenticationToken} used for authenticating the
 * request.
 *
 * @author Joe Grandja
 * @see AuthenticationConverter
 * @see OAuth2ClientRegistrationAuthenticationToken
 * @see OAuth2ClientRegistrationEndpointFilter
 */
public final class OAuth2ClientRegistrationAuthenticationConverter implements AuthenticationConverter {

  private final HttpMessageConverter<OAuth2ClientRegistration> clientRegistrationHttpMessageConverter = new OAuth2ClientRegistrationHttpMessageConverter();

  @Override
  public Authentication convert(ServerHttpExchange request) {
    Authentication principal = SecurityContextHolder.getContext().getAuthentication();

    OAuth2ClientRegistration clientRegistration;
    try {
      clientRegistration = this.clientRegistrationHttpMessageConverter.read(OAuth2ClientRegistration.class, request);
    }
    catch (Exception ex) {
      OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST,
              "OAuth 2.0 Client Registration Error: " + ex.getMessage(),
              "https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.2");
      throw new OAuth2AuthenticationException(error, ex);
    }

    return new OAuth2ClientRegistrationAuthenticationToken(principal, clientRegistration);
  }

}
