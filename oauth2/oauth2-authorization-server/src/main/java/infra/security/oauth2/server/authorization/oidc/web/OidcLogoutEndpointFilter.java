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

package infra.security.oauth2.server.authorization.oidc.web;

import java.io.IOException;

import infra.http.HttpMethod;
import infra.http.HttpStatus;
import infra.util.Assert;
import infra.security.authentication.AuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationProvider;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import infra.security.oauth2.server.authorization.oidc.web.authentication.OidcLogoutAuthenticationConverter;
import infra.security.oauth2.server.authorization.oidc.web.authentication.OidcLogoutAuthenticationSuccessHandler;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.OrRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * A {@code Filter} that processes OpenID Connect 1.0 RP-Initiated Logout Requests.
 *
 * @author Joe Grandja
 * @see OidcLogoutAuthenticationConverter
 * @see OidcLogoutAuthenticationSuccessHandler
 * @see OidcLogoutAuthenticationProvider
 * @see <a href="https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout">2.
 * RP-Initiated Logout</a>
 */
public final class OidcLogoutEndpointFilter extends GenericFilterBean {

  /**
   * The default endpoint {@code URI} for OpenID Connect 1.0 RP-Initiated Logout
   * Requests.
   */
  private static final String DEFAULT_OIDC_LOGOUT_ENDPOINT_URI = "/connect/logout";

  private final AuthenticationManager authenticationManager;

  private final RequestMatcher logoutEndpointMatcher;

  private AuthenticationConverter authenticationConverter;

  private AuthenticationSuccessHandler authenticationSuccessHandler = new OidcLogoutAuthenticationSuccessHandler();

  private AuthenticationFailureHandler authenticationFailureHandler = this::sendErrorResponse;

  /**
   * Constructs an {@code OidcLogoutEndpointFilter} using the provided parameters.
   *
   * @param authenticationManager the authentication manager
   */
  public OidcLogoutEndpointFilter(AuthenticationManager authenticationManager) {
    this(authenticationManager, DEFAULT_OIDC_LOGOUT_ENDPOINT_URI);
  }

  /**
   * Constructs an {@code OidcLogoutEndpointFilter} using the provided parameters.
   *
   * @param authenticationManager the authentication manager
   * @param logoutEndpointUri the endpoint {@code URI} for OpenID Connect 1.0
   * RP-Initiated Logout Requests
   */
  public OidcLogoutEndpointFilter(AuthenticationManager authenticationManager, String logoutEndpointUri) {
    Assert.notNull(authenticationManager, "authenticationManager is required");
    Assert.hasText(logoutEndpointUri, "logoutEndpointUri cannot be empty");
    this.authenticationManager = authenticationManager;
    this.logoutEndpointMatcher = new OrRequestMatcher(
            PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.GET, logoutEndpointUri),
            PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, logoutEndpointUri));
    this.authenticationConverter = new OidcLogoutAuthenticationConverter();
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain filterChain)
          throws Exception {

    if (!this.logoutEndpointMatcher.matches(request)) {
      filterChain.doFilter(request);
      return;
    }

    try {
      Authentication oidcLogoutAuthentication = this.authenticationConverter.convert(request);
      Assert.notNull(oidcLogoutAuthentication, "oidcLogoutAuthentication is required");

      Authentication oidcLogoutAuthenticationResult = this.authenticationManager
              .authenticate(oidcLogoutAuthentication);

      this.authenticationSuccessHandler.onAuthenticationSuccess(request, oidcLogoutAuthenticationResult);
    }
    catch (OAuth2AuthenticationException ex) {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Logout request failed: {}", ex.getError(), ex);
      }
      this.authenticationFailureHandler.onAuthenticationFailure(request, ex);
    }
    catch (Exception ex) {
      OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST,
              "OpenID Connect 1.0 RP-Initiated Logout Error: " + ex.getMessage(),
              "https://openid.net/specs/openid-connect-rpinitiated-1_0.html#ValidationAndErrorHandling");
      if (this.logger.isTraceEnabled()) {
        this.logger.trace(error, ex);
      }
      this.authenticationFailureHandler.onAuthenticationFailure(request,
              new OAuth2AuthenticationException(error));
    }
  }

  /**
   * Sets the {@link AuthenticationConverter} used when attempting to extract a Logout
   * Request from {@link ServerHttpExchange} to an instance of
   * {@link OidcLogoutAuthenticationToken} used for authenticating the request.
   *
   * @param authenticationConverter the {@link AuthenticationConverter} used when
   * attempting to extract a Logout Request from {@link ServerHttpExchange}
   */
  public void setAuthenticationConverter(AuthenticationConverter authenticationConverter) {
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    this.authenticationConverter = authenticationConverter;
  }

  /**
   * Sets the {@link AuthenticationSuccessHandler} used for handling an
   * {@link OidcLogoutAuthenticationToken} and performing the logout.
   *
   * @param authenticationSuccessHandler the {@link AuthenticationSuccessHandler} used
   * for handling an {@link OidcLogoutAuthenticationToken}
   */
  public void setAuthenticationSuccessHandler(AuthenticationSuccessHandler authenticationSuccessHandler) {
    Assert.notNull(authenticationSuccessHandler, "authenticationSuccessHandler is required");
    this.authenticationSuccessHandler = authenticationSuccessHandler;
  }

  /**
   * Sets the {@link AuthenticationFailureHandler} used for handling an
   * {@link OAuth2AuthenticationException} and returning the {@link OAuth2Error Error
   * Response}.
   *
   * @param authenticationFailureHandler the {@link AuthenticationFailureHandler} used
   * for handling an {@link OAuth2AuthenticationException}
   */
  public void setAuthenticationFailureHandler(AuthenticationFailureHandler authenticationFailureHandler) {
    Assert.notNull(authenticationFailureHandler, "authenticationFailureHandler is required");
    this.authenticationFailureHandler = authenticationFailureHandler;
  }

  private void sendErrorResponse(ServerHttpExchange request,
          AuthenticationException exception) throws IOException {

    OAuth2Error error = ((OAuth2AuthenticationException) exception).getError();
    request.sendError(HttpStatus.BAD_REQUEST.value(), error.toString());
  }

}
