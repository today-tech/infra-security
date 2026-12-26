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

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.core.Authentication;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import infra.security.oauth2.server.authorization.oidc.web.OidcLogoutEndpointFilter;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.RedirectStrategy;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.logout.LogoutHandler;
import infra.security.web.authentication.logout.SecurityContextLogoutHandler;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;
import infra.web.util.UriComponentsBuilder;
import infra.web.util.UriUtils;

/**
 * An implementation of an {@link AuthenticationSuccessHandler} used for handling an
 * {@link OidcLogoutAuthenticationToken} and performing the OpenID Connect 1.0
 * RP-Initiated Logout.
 *
 * @author Joe Grandja
 * @see OidcLogoutEndpointFilter#setAuthenticationSuccessHandler(AuthenticationSuccessHandler)
 * @see LogoutHandler
 */
public final class OidcLogoutAuthenticationSuccessHandler implements AuthenticationSuccessHandler {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private final RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();

  private final SecurityContextLogoutHandler securityContextLogoutHandler = new SecurityContextLogoutHandler();

  private LogoutHandler logoutHandler = this::performLogout;

  @Override
  public void onAuthenticationSuccess(ServerHttpExchange request,
          Authentication authentication) throws Exception {

    if (!(authentication instanceof OidcLogoutAuthenticationToken)) {
      if (this.logger.isErrorEnabled()) {
        this.logger.error(Authentication.class.getSimpleName() + " must be of type "
                + OidcLogoutAuthenticationToken.class.getName() + " but was "
                + authentication.getClass().getName());
      }
      OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.SERVER_ERROR,
              "Unable to process the OpenID Connect 1.0 RP-Initiated Logout response.", null);
      throw new OAuth2AuthenticationException(error);
    }

    this.logoutHandler.logout(request, authentication);

    sendLogoutRedirect(request, authentication);
  }

  /**
   * Sets the {@link LogoutHandler} used for performing logout.
   *
   * @param logoutHandler the {@link LogoutHandler} used for performing logout
   */
  public void setLogoutHandler(LogoutHandler logoutHandler) {
    Assert.notNull(logoutHandler, "logoutHandler is required");
    this.logoutHandler = logoutHandler;
  }

  private void performLogout(ServerHttpExchange request,
          @Nullable Authentication authentication) {
    if (!(authentication instanceof OidcLogoutAuthenticationToken oidcLogoutAuthentication)) {
      return;
    }

    // Check for active user session
    if (oidcLogoutAuthentication.isPrincipalAuthenticated()) {
      this.securityContextLogoutHandler.logout(request, (Authentication) oidcLogoutAuthentication.getPrincipal());
    }
  }

  private void sendLogoutRedirect(ServerHttpExchange request,
          Authentication authentication) throws IOException {
    OidcLogoutAuthenticationToken oidcLogoutAuthentication = (OidcLogoutAuthenticationToken) authentication;

    String redirectUri = "/";
    if (oidcLogoutAuthentication.isAuthenticated()
            && StringUtils.hasText(oidcLogoutAuthentication.getPostLogoutRedirectUri())) {
      // Use the `post_logout_redirect_uri` parameter
      UriComponentsBuilder uriBuilder = UriComponentsBuilder
              .forURIString(oidcLogoutAuthentication.getPostLogoutRedirectUri());
      if (StringUtils.hasText(oidcLogoutAuthentication.getState())) {
        uriBuilder.queryParam(OAuth2ParameterNames.STATE,
                UriUtils.encode(oidcLogoutAuthentication.getState(), StandardCharsets.UTF_8));
      }
      // build(true) -> Components are explicitly encoded
      redirectUri = uriBuilder.build(true).toUriString();
    }
    this.redirectStrategy.sendRedirect(request, redirectUri);
  }

}
