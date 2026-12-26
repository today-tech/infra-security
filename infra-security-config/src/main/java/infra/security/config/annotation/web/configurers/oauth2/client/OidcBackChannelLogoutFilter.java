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

package infra.security.config.annotation.web.configurers.oauth2.client;

import java.io.IOException;

import infra.http.HttpStatus;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.AuthenticationServiceException;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.http.converter.OAuth2ErrorHttpMessageConverter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.logout.LogoutHandler;
import infra.util.Assert;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * A filter for the Client-side OIDC Back-Channel Logout endpoint
 *
 * @author Josh Cummings
 * @see <a target="_blank" href=
 * "https://openid.net/specs/openid-connect-backchannel-1_0.html">OIDC Back-Channel Logout
 * Spec</a>
 */
class OidcBackChannelLogoutFilter extends GenericFilterBean {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private final AuthenticationConverter authenticationConverter;

  private final AuthenticationManager authenticationManager;

  private final OAuth2ErrorHttpMessageConverter errorHttpMessageConverter = new OAuth2ErrorHttpMessageConverter();

  private final LogoutHandler logoutHandler;

  /**
   * Construct an {@link OidcBackChannelLogoutFilter}
   *
   * @param authenticationConverter the {@link AuthenticationConverter} for deriving
   * Logout Token authentication
   * @param authenticationManager the {@link AuthenticationManager} for authenticating
   * Logout Tokens
   */
  OidcBackChannelLogoutFilter(AuthenticationConverter authenticationConverter,
          AuthenticationManager authenticationManager, LogoutHandler logoutHandler) {
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    Assert.notNull(authenticationManager, "authenticationManager is required");
    Assert.notNull(logoutHandler, "logoutHandler is required");
    this.authenticationConverter = authenticationConverter;
    this.authenticationManager = authenticationManager;
    this.logoutHandler = logoutHandler;
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain)
          throws Exception {
    Authentication token;
    try {
      token = this.authenticationConverter.convert(request);
    }
    catch (AuthenticationServiceException ex) {
      this.logger.debug("Failed to process OIDC Back-Channel Logout", ex);
      throw ex;
    }
    catch (AuthenticationException ex) {
      handleAuthenticationFailure(request, ex);
      return;
    }
    if (token == null) {
      chain.doFilter(request);
      return;
    }
    Authentication authentication;
    try {
      authentication = this.authenticationManager.authenticate(token);
    }
    catch (AuthenticationServiceException ex) {
      this.logger.debug("Failed to process OIDC Back-Channel Logout", ex);
      throw ex;
    }
    catch (AuthenticationException ex) {
      handleAuthenticationFailure(request, ex);
      return;
    }
    this.logoutHandler.logout(request, authentication);
  }

  private void handleAuthenticationFailure(ServerHttpExchange response, Exception ex) throws IOException {
    this.logger.debug("Failed to process OIDC Back-Channel Logout", ex);
    response.setStatus(HttpStatus.BAD_REQUEST);
    this.errorHttpMessageConverter.write(oauth2Error(ex), null, response.asHttpOutputMessage());
  }

  private OAuth2Error oauth2Error(Exception ex) {
    if (ex instanceof OAuth2AuthenticationException oauth2) {
      return oauth2.getError();
    }
    return new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST, ex.getMessage(),
            "https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation");
  }

}
