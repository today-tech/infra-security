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

package infra.security.oauth2.server.authorization.web;

import java.io.IOException;
import java.util.Arrays;

import infra.http.HttpStatus;
import infra.http.converter.HttpMessageConverter;
import infra.util.Assert;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.http.converter.OAuth2ErrorHttpMessageConverter;
import infra.security.oauth2.server.authorization.authentication.ClientSecretAuthenticationProvider;
import infra.security.oauth2.server.authorization.authentication.JwtClientAssertionAuthenticationProvider;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.PublicClientAuthenticationProvider;
import infra.security.oauth2.server.authorization.authentication.X509ClientCertificateAuthenticationProvider;
import infra.security.oauth2.server.authorization.web.authentication.ClientSecretBasicAuthenticationConverter;
import infra.security.oauth2.server.authorization.web.authentication.ClientSecretPostAuthenticationConverter;
import infra.security.oauth2.server.authorization.web.authentication.JwtClientAssertionAuthenticationConverter;
import infra.security.oauth2.server.authorization.web.authentication.PublicClientAuthenticationConverter;
import infra.security.oauth2.server.authorization.web.authentication.X509ClientCertificateAuthenticationConverter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.DelegatingAuthenticationConverter;
import infra.security.web.authentication.WebAuthenticationDetailsSource;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * A {@code Filter} that processes an authentication request for an OAuth 2.0 Client.
 *
 * @author Joe Grandja
 * @author Patryk Kostrzewa
 * @see AuthenticationManager
 * @see JwtClientAssertionAuthenticationConverter
 * @see JwtClientAssertionAuthenticationProvider
 * @see X509ClientCertificateAuthenticationConverter
 * @see X509ClientCertificateAuthenticationProvider
 * @see ClientSecretBasicAuthenticationConverter
 * @see ClientSecretPostAuthenticationConverter
 * @see ClientSecretAuthenticationProvider
 * @see PublicClientAuthenticationConverter
 * @see PublicClientAuthenticationProvider
 * @see <a target="_blank" href=
 * "https://datatracker.ietf.org/doc/html/rfc6749#section-2.3">Section 2.3 Client
 * Authentication</a>
 * @see <a target="_blank" href=
 * "https://datatracker.ietf.org/doc/html/rfc6749#section-3.2.1">Section 3.2.1 Token
 * Endpoint Client Authentication</a>
 */
public final class OAuth2ClientAuthenticationFilter extends GenericFilterBean {

  private final AuthenticationManager authenticationManager;

  private final RequestMatcher requestMatcher;

  private final HttpMessageConverter<OAuth2Error> errorHttpResponseConverter = new OAuth2ErrorHttpMessageConverter();

  private final AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource = new WebAuthenticationDetailsSource();

  private AuthenticationConverter authenticationConverter;

  private AuthenticationSuccessHandler authenticationSuccessHandler = this::onAuthenticationSuccess;

  private AuthenticationFailureHandler authenticationFailureHandler = this::onAuthenticationFailure;

  /**
   * Constructs an {@code OAuth2ClientAuthenticationFilter} using the provided
   * parameters.
   *
   * @param authenticationManager the {@link AuthenticationManager} used for
   * authenticating the client
   * @param requestMatcher the {@link RequestMatcher} used for matching against the
   * {@code ServerHttpExchange}
   */
  public OAuth2ClientAuthenticationFilter(AuthenticationManager authenticationManager,
          RequestMatcher requestMatcher) {
    Assert.notNull(authenticationManager, "authenticationManager is required");
    Assert.notNull(requestMatcher, "requestMatcher is required");
    this.authenticationManager = authenticationManager;
    this.requestMatcher = requestMatcher;
    // @formatter:off
		this.authenticationConverter = new DelegatingAuthenticationConverter(
				Arrays.asList(
						new JwtClientAssertionAuthenticationConverter(),
						new ClientSecretBasicAuthenticationConverter(),
						new ClientSecretPostAuthenticationConverter(),
						new PublicClientAuthenticationConverter(),
						new X509ClientCertificateAuthenticationConverter()));
		// @formatter:on
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain filterChain)
          throws Exception {

    if (!this.requestMatcher.matches(request)) {
      filterChain.doFilter(request);
      return;
    }

    try {
      Authentication authenticationRequest = this.authenticationConverter.convert(request);
      if (authenticationRequest instanceof AbstractAuthenticationToken authenticationToken) {
        authenticationToken.setDetails(this.authenticationDetailsSource.buildDetails(request));
      }
      if (authenticationRequest != null) {
        validateClientIdentifier(authenticationRequest);
        Authentication authenticationResult = this.authenticationManager.authenticate(authenticationRequest);
        this.authenticationSuccessHandler.onAuthenticationSuccess(request, authenticationResult);
      }
      filterChain.doFilter(request);

    }
    catch (OAuth2AuthenticationException ex) {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Client authentication failed: {}", ex.getError(), ex);
      }
      this.authenticationFailureHandler.onAuthenticationFailure(request, ex);
    }
  }

  /**
   * Sets the {@link AuthenticationConverter} used when attempting to extract client
   * credentials from {@link ServerHttpExchange} to an instance of
   * {@link OAuth2ClientAuthenticationToken} used for authenticating the client.
   *
   * @param authenticationConverter the {@link AuthenticationConverter} used when
   * attempting to extract client credentials from {@link ServerHttpExchange}
   */
  public void setAuthenticationConverter(AuthenticationConverter authenticationConverter) {
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    this.authenticationConverter = authenticationConverter;
  }

  /**
   * Sets the {@link AuthenticationSuccessHandler} used for handling a successful client
   * authentication and associating the {@link OAuth2ClientAuthenticationToken} to the
   * {@link SecurityContext}.
   *
   * @param authenticationSuccessHandler the {@link AuthenticationSuccessHandler} used
   * for handling a successful client authentication
   */
  public void setAuthenticationSuccessHandler(AuthenticationSuccessHandler authenticationSuccessHandler) {
    Assert.notNull(authenticationSuccessHandler, "authenticationSuccessHandler is required");
    this.authenticationSuccessHandler = authenticationSuccessHandler;
  }

  /**
   * Sets the {@link AuthenticationFailureHandler} used for handling a failed client
   * authentication and returning the {@link OAuth2Error Error Response}.
   *
   * @param authenticationFailureHandler the {@link AuthenticationFailureHandler} used
   * for handling a failed client authentication
   */
  public void setAuthenticationFailureHandler(AuthenticationFailureHandler authenticationFailureHandler) {
    Assert.notNull(authenticationFailureHandler, "authenticationFailureHandler is required");
    this.authenticationFailureHandler = authenticationFailureHandler;
  }

  private void onAuthenticationSuccess(ServerHttpExchange request,
          Authentication authentication) {

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(authentication);
    SecurityContextHolder.setContext(securityContext);
  }

  private void onAuthenticationFailure(ServerHttpExchange request, AuthenticationException exception) throws IOException {
    SecurityContextHolder.clearContext();

    // TODO
    // The authorization server MAY return an HTTP 401 (Unauthorized) status code
    // to indicate which HTTP authentication schemes are supported.
    // If the client attempted to authenticate via the "Authorization" request header
    // field,
    // the authorization server MUST respond with an HTTP 401 (Unauthorized) status
    // code and
    // include the "WWW-Authenticate" response header field
    // matching the authentication scheme used by the client.

    OAuth2Error error = ((OAuth2AuthenticationException) exception).getError();
    if (OAuth2ErrorCodes.INVALID_CLIENT.equals(error.getErrorCode())) {
      request.setStatus(HttpStatus.UNAUTHORIZED);
    }
    else {
      request.setStatus(HttpStatus.BAD_REQUEST);
    }
    // We don't want to reveal too much information to the caller so just return the
    // error code
    OAuth2Error errorResponse = new OAuth2Error(error.getErrorCode());
    this.errorHttpResponseConverter.write(errorResponse, null, request.asHttpOutputMessage());
  }

  private static void validateClientIdentifier(Authentication authentication) {
    if (!(authentication instanceof OAuth2ClientAuthenticationToken)) {
      return;
    }

    // As per spec, in Appendix A.1.
    // https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-07#appendix-A.1
    // The syntax for client_id is *VSCHAR (%x20-7E):
    // -> Hex 20 -> ASCII 32 -> space
    // -> Hex 7E -> ASCII 126 -> tilde

    OAuth2ClientAuthenticationToken clientAuthentication = (OAuth2ClientAuthenticationToken) authentication;
    String clientId = (String) clientAuthentication.getPrincipal();
    for (int i = 0; i < clientId.length(); i++) {
      char charAt = clientId.charAt(i);
      if (!(charAt >= 32 && charAt <= 126)) {
        throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_REQUEST);
      }
    }
  }

}
