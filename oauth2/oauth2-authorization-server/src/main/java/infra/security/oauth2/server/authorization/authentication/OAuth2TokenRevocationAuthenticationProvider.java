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

package infra.security.oauth2.server.authorization.authentication;

import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.authentication.AuthenticationProvider;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.OAuth2Token;
import infra.security.oauth2.server.authorization.OAuth2Authorization;
import infra.security.oauth2.server.authorization.OAuth2AuthorizationService;
import infra.security.oauth2.server.authorization.client.RegisteredClient;

/**
 * An {@link AuthenticationProvider} implementation for OAuth 2.0 Token Revocation.
 *
 * @author Vivek Babu
 * @author Joe Grandja
 * @see OAuth2TokenRevocationAuthenticationToken
 * @see OAuth2AuthorizationService
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc7009#section-2.1">Section
 * 2.1 Revocation Request</a>
 */
public final class OAuth2TokenRevocationAuthenticationProvider implements AuthenticationProvider {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private final OAuth2AuthorizationService authorizationService;

  /**
   * Constructs an {@code OAuth2TokenRevocationAuthenticationProvider} using the
   * provided parameters.
   *
   * @param authorizationService the authorization service
   */
  public OAuth2TokenRevocationAuthenticationProvider(OAuth2AuthorizationService authorizationService) {
    Assert.notNull(authorizationService, "authorizationService is required");
    this.authorizationService = authorizationService;
  }

  @Override
  public Authentication authenticate(Authentication authentication) throws AuthenticationException {
    OAuth2TokenRevocationAuthenticationToken tokenRevocationAuthentication = (OAuth2TokenRevocationAuthenticationToken) authentication;

    OAuth2ClientAuthenticationToken clientPrincipal = OAuth2AuthenticationProviderUtils
            .getAuthenticatedClientElseThrowInvalidClient(tokenRevocationAuthentication);
    RegisteredClient registeredClient = clientPrincipal.getRegisteredClient();
    Assert.notNull(registeredClient, "registeredClient is required");

    OAuth2Authorization authorization = this.authorizationService
            .findByToken(tokenRevocationAuthentication.getToken(), null);
    if (authorization == null) {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Did not authenticate token revocation request since token was not found");
      }
      // Return the authentication request when token not found
      return tokenRevocationAuthentication;
    }

    if (!registeredClient.getId().equals(authorization.getRegisteredClientId())) {
      throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
    }

    OAuth2Authorization.Token<OAuth2Token> token = authorization.getToken(tokenRevocationAuthentication.getToken());
    Assert.notNull(token, "token is required");
    authorization = OAuth2Authorization.from(authorization).invalidate(token.getToken()).build();
    this.authorizationService.save(authorization);

    if (this.logger.isTraceEnabled()) {
      this.logger.trace("Saved authorization with revoked token");
      // This log is kept separate for consistency with other providers
      this.logger.trace("Authenticated token revocation request");
    }

    return new OAuth2TokenRevocationAuthenticationToken(token.getToken(), clientPrincipal);
  }

  @Override
  public boolean supports(Class<?> authentication) {
    return OAuth2TokenRevocationAuthenticationToken.class.isAssignableFrom(authentication);
  }

}
