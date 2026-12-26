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
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;

import infra.core.ParameterizedTypeReference;
import infra.http.HttpMethod;
import infra.http.HttpStatus;
import infra.http.MediaType;
import infra.http.converter.GenericHttpMessageConverter;
import infra.util.Assert;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.core.Authentication;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.server.authorization.authentication.OAuth2PushedAuthorizationRequestAuthenticationProvider;
import infra.security.oauth2.server.authorization.authentication.OAuth2PushedAuthorizationRequestAuthenticationToken;
import infra.security.oauth2.server.authorization.web.authentication.OAuth2AuthorizationCodeRequestAuthenticationConverter;
import infra.security.oauth2.server.authorization.web.authentication.OAuth2ErrorAuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.WebAuthenticationDetailsSource;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * A {@code Filter} for the OAuth 2.0 Pushed Authorization Request endpoint, which handles
 * the processing of the OAuth 2.0 Pushed Authorization Request.
 *
 * @author Joe Grandja
 * @see AuthenticationManager
 * @see OAuth2PushedAuthorizationRequestAuthenticationProvider
 * @see <a target="_blank" href=
 * "https://datatracker.ietf.org/doc/html/rfc9126#name-pushed-authorization-reques">Section
 * 2. Pushed Authorization Request Endpoint</a>
 * @see <a target="_blank" href=
 * "https://datatracker.ietf.org/doc/html/rfc9126#section-2.1">Section 2.1 Pushed
 * Authorization Request</a>
 * @see <a target="_blank" href=
 * "https://datatracker.ietf.org/doc/html/rfc9126#section-2.2">Section 2.2 Pushed
 * Authorization Response</a>
 */
public final class OAuth2PushedAuthorizationRequestEndpointFilter extends GenericFilterBean {

  /**
   * The default endpoint {@code URI} for pushed authorization requests.
   */
  private static final String DEFAULT_PUSHED_AUTHORIZATION_REQUEST_ENDPOINT_URI = "/oauth2/par";

  private static final ParameterizedTypeReference<Map<String, Object>> STRING_OBJECT_MAP = new ParameterizedTypeReference<>() {
  };

  private static final GenericHttpMessageConverter<Object> JSON_MESSAGE_CONVERTER;

  static {
    GenericHttpMessageConverter<Object> converter = HttpMessageConverters.getJsonMessageConverter();
    Assert.notNull(converter, "Unable to locate a supported JSON message converter");
    JSON_MESSAGE_CONVERTER = converter;
  }

  private final AuthenticationManager authenticationManager;

  private final RequestMatcher pushedAuthorizationRequestEndpointMatcher;

  private AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource = new WebAuthenticationDetailsSource();

  private AuthenticationConverter authenticationConverter;

  private AuthenticationSuccessHandler authenticationSuccessHandler = this::sendPushedAuthorizationResponse;

  private AuthenticationFailureHandler authenticationFailureHandler = new OAuth2ErrorAuthenticationFailureHandler();

  /**
   * Constructs an {@code OAuth2PushedAuthorizationRequestEndpointFilter} using the
   * provided parameters.
   *
   * @param authenticationManager the authentication manager
   */
  public OAuth2PushedAuthorizationRequestEndpointFilter(AuthenticationManager authenticationManager) {
    this(authenticationManager, DEFAULT_PUSHED_AUTHORIZATION_REQUEST_ENDPOINT_URI);
  }

  /**
   * Constructs an {@code OAuth2PushedAuthorizationRequestEndpointFilter} using the
   * provided parameters.
   *
   * @param authenticationManager the authentication manager
   * @param pushedAuthorizationRequestEndpointUri the endpoint {@code URI} for pushed
   * authorization requests
   */
  public OAuth2PushedAuthorizationRequestEndpointFilter(AuthenticationManager authenticationManager,
          String pushedAuthorizationRequestEndpointUri) {
    Assert.notNull(authenticationManager, "authenticationManager is required");
    Assert.hasText(pushedAuthorizationRequestEndpointUri, "pushedAuthorizationRequestEndpointUri cannot be empty");
    this.authenticationManager = authenticationManager;
    this.pushedAuthorizationRequestEndpointMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.POST, pushedAuthorizationRequestEndpointUri);
    this.authenticationConverter = new OAuth2AuthorizationCodeRequestAuthenticationConverter();
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (!this.pushedAuthorizationRequestEndpointMatcher.matches(request)) {
      chain.doFilter(request);
      return;
    }

    try {
      Authentication pushedAuthorizationRequestAuthentication = this.authenticationConverter.convert(request);
      Assert.notNull(pushedAuthorizationRequestAuthentication,
              "pushedAuthorizationRequestAuthentication is required");
      if (pushedAuthorizationRequestAuthentication instanceof AbstractAuthenticationToken) {
        ((AbstractAuthenticationToken) pushedAuthorizationRequestAuthentication)
                .setDetails(this.authenticationDetailsSource.buildDetails(request));
      }
      Authentication pushedAuthorizationRequestAuthenticationResult = this.authenticationManager
              .authenticate(pushedAuthorizationRequestAuthentication);

      this.authenticationSuccessHandler.onAuthenticationSuccess(request, pushedAuthorizationRequestAuthenticationResult);

    }
    catch (OAuth2AuthenticationException ex) {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Pushed authorization request failed: {}", ex.getError(), ex);
      }
      this.authenticationFailureHandler.onAuthenticationFailure(request, ex);
    }
  }

  /**
   * Sets the {@link AuthenticationDetailsSource} used for building an authentication
   * details instance from {@link ServerHttpExchange}.
   *
   * @param authenticationDetailsSource the {@link AuthenticationDetailsSource} used for
   * building an authentication details instance from {@link ServerHttpExchange}
   */
  public void setAuthenticationDetailsSource(
          AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource) {
    Assert.notNull(authenticationDetailsSource, "authenticationDetailsSource is required");
    this.authenticationDetailsSource = authenticationDetailsSource;
  }

  /**
   * Sets the {@link AuthenticationConverter} used when attempting to extract a Pushed
   * Authorization Request from {@link ServerHttpExchange} to an instance of
   * {@link OAuth2PushedAuthorizationRequestAuthenticationToken} used for authenticating
   * the request.
   *
   * @param authenticationConverter the {@link AuthenticationConverter} used when
   * attempting to extract a Pushed Authorization Request from
   * {@link ServerHttpExchange}
   */
  public void setAuthenticationConverter(AuthenticationConverter authenticationConverter) {
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    this.authenticationConverter = authenticationConverter;
  }

  /**
   * Sets the {@link AuthenticationSuccessHandler} used for handling an
   * {@link OAuth2PushedAuthorizationRequestAuthenticationToken} and returning the
   * Pushed Authorization Response.
   *
   * @param authenticationSuccessHandler the {@link AuthenticationSuccessHandler} used
   * for handling an {@link OAuth2PushedAuthorizationRequestAuthenticationToken}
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

  private void sendPushedAuthorizationResponse(ServerHttpExchange request,
          Authentication authentication) throws IOException {

    OAuth2PushedAuthorizationRequestAuthenticationToken pushedAuthorizationRequestAuthentication = (OAuth2PushedAuthorizationRequestAuthenticationToken) authentication;

    Map<String, Object> pushedAuthorizationResponse = new LinkedHashMap<>();
    pushedAuthorizationResponse.put(OAuth2ParameterNames.REQUEST_URI,
            pushedAuthorizationRequestAuthentication.getRequestUri());
    long expiresIn = ChronoUnit.SECONDS.between(Instant.now(),
            pushedAuthorizationRequestAuthentication.getRequestUriExpiresAt());
    pushedAuthorizationResponse.put(OAuth2ParameterNames.EXPIRES_IN, expiresIn);

    request.setStatus(HttpStatus.CREATED);

    JSON_MESSAGE_CONVERTER.write(pushedAuthorizationResponse, STRING_OBJECT_MAP.getType(),
            MediaType.APPLICATION_JSON, request.asHttpOutputMessage());
  }

}
