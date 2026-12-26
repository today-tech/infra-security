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

import infra.http.HttpMethod;
import infra.http.HttpStatus;
import infra.http.converter.HttpMessageConverter;
import infra.util.Assert;
import infra.security.authentication.AuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.http.converter.OAuth2ErrorHttpMessageConverter;
import infra.security.oauth2.server.authorization.OAuth2ClientRegistration;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationProvider;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationToken;
import infra.security.oauth2.server.authorization.http.converter.OAuth2ClientRegistrationHttpMessageConverter;
import infra.security.oauth2.server.authorization.web.authentication.OAuth2ClientRegistrationAuthenticationConverter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * A {@code Filter} that processes OAuth 2.0 Dynamic Client Registration Requests.
 *
 * @author Joe Grandja
 * @see OAuth2ClientRegistration
 * @see OAuth2ClientRegistrationAuthenticationConverter
 * @see OAuth2ClientRegistrationAuthenticationProvider
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7591#section-3">3. Client
 * Registration Endpoint</a>
 */
public final class OAuth2ClientRegistrationEndpointFilter extends GenericFilterBean {

  /**
   * The default endpoint {@code URI} for OAuth 2.0 Client Registration requests.
   */
  private static final String DEFAULT_OAUTH2_CLIENT_REGISTRATION_ENDPOINT_URI = "/oauth2/register";

  private final AuthenticationManager authenticationManager;

  private final RequestMatcher clientRegistrationEndpointMatcher;

  private final HttpMessageConverter<OAuth2ClientRegistration> clientRegistrationHttpMessageConverter = new OAuth2ClientRegistrationHttpMessageConverter();

  private final HttpMessageConverter<OAuth2Error> errorHttpResponseConverter = new OAuth2ErrorHttpMessageConverter();

  private AuthenticationConverter authenticationConverter = new OAuth2ClientRegistrationAuthenticationConverter();

  private AuthenticationSuccessHandler authenticationSuccessHandler = this::sendClientRegistrationResponse;

  private AuthenticationFailureHandler authenticationFailureHandler = this::sendErrorResponse;

  /**
   * Constructs an {@code OAuth2ClientRegistrationEndpointFilter} using the provided
   * parameters.
   *
   * @param authenticationManager the authentication manager
   */
  public OAuth2ClientRegistrationEndpointFilter(AuthenticationManager authenticationManager) {
    this(authenticationManager, DEFAULT_OAUTH2_CLIENT_REGISTRATION_ENDPOINT_URI);
  }

  /**
   * Constructs an {@code OAuth2ClientRegistrationEndpointFilter} using the provided
   * parameters.
   *
   * @param authenticationManager the authentication manager
   * @param clientRegistrationEndpointUri the endpoint {@code URI} for OAuth 2.0 Client
   * Registration requests
   */
  public OAuth2ClientRegistrationEndpointFilter(AuthenticationManager authenticationManager,
          String clientRegistrationEndpointUri) {
    Assert.notNull(authenticationManager, "authenticationManager is required");
    Assert.hasText(clientRegistrationEndpointUri, "clientRegistrationEndpointUri cannot be empty");
    this.authenticationManager = authenticationManager;
    this.clientRegistrationEndpointMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.POST, clientRegistrationEndpointUri);
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (!this.clientRegistrationEndpointMatcher.matches(request)) {
      chain.doFilter(request);
      return;
    }

    try {
      Authentication clientRegistrationAuthentication = this.authenticationConverter.convert(request);
      Assert.notNull(clientRegistrationAuthentication, "clientRegistrationAuthentication is required");

      Authentication clientRegistrationAuthenticationResult = this.authenticationManager
              .authenticate(clientRegistrationAuthentication);

      this.authenticationSuccessHandler.onAuthenticationSuccess(request, clientRegistrationAuthenticationResult);
    }
    catch (OAuth2AuthenticationException ex) {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Client registration request failed: {}", ex.getError(), ex);
      }
      this.authenticationFailureHandler.onAuthenticationFailure(request, ex);
    }
    catch (Exception ex) {
      OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST,
              "OAuth 2.0 Client Registration Error: " + ex.getMessage(),
              "https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.2");
      if (this.logger.isTraceEnabled()) {
        this.logger.trace(error.getDescription(), ex);
      }
      this.authenticationFailureHandler.onAuthenticationFailure(request, new OAuth2AuthenticationException(error));
    }
    finally {
      SecurityContextHolder.clearContext();
    }
  }

  /**
   * Sets the {@link AuthenticationConverter} used when attempting to extract a Client
   * Registration Request from {@link ServerHttpExchange} to an instance of
   * {@link OAuth2ClientRegistrationAuthenticationToken} used for authenticating the
   * request.
   *
   * @param authenticationConverter an {@link AuthenticationConverter} used when
   * attempting to extract a Client Registration Request from {@link ServerHttpExchange}
   */
  public void setAuthenticationConverter(AuthenticationConverter authenticationConverter) {
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    this.authenticationConverter = authenticationConverter;
  }

  /**
   * Sets the {@link AuthenticationSuccessHandler} used for handling an
   * {@link OAuth2ClientRegistrationAuthenticationToken} and returning the
   * {@link OAuth2ClientRegistration Client Registration Response}.
   *
   * @param authenticationSuccessHandler the {@link AuthenticationSuccessHandler} used
   * for handling an {@link OAuth2ClientRegistrationAuthenticationToken}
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

  private void sendClientRegistrationResponse(ServerHttpExchange request, Authentication authentication) throws IOException {
    OAuth2ClientRegistration clientRegistration = ((OAuth2ClientRegistrationAuthenticationToken) authentication)
            .getClientRegistration();
    request.setStatus(HttpStatus.CREATED);
    this.clientRegistrationHttpMessageConverter.write(clientRegistration, null, request.asHttpOutputMessage());
  }

  private void sendErrorResponse(ServerHttpExchange request, AuthenticationException authenticationException) throws IOException {
    OAuth2Error error = ((OAuth2AuthenticationException) authenticationException).getError();
    HttpStatus httpStatus = HttpStatus.BAD_REQUEST;
    if (OAuth2ErrorCodes.INVALID_TOKEN.equals(error.getErrorCode())) {
      httpStatus = HttpStatus.UNAUTHORIZED;
    }
    else if (OAuth2ErrorCodes.INSUFFICIENT_SCOPE.equals(error.getErrorCode())) {
      httpStatus = HttpStatus.FORBIDDEN;
    }
    else if (OAuth2ErrorCodes.INVALID_CLIENT.equals(error.getErrorCode())) {
      httpStatus = HttpStatus.UNAUTHORIZED;
    }
    request.setStatus(httpStatus);
    this.errorHttpResponseConverter.write(error, null, request.asHttpOutputMessage());
  }

}
