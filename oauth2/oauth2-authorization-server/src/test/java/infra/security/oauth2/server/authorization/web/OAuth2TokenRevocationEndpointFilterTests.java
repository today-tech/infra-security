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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.function.Consumer;

import infra.http.HttpStatus;
import infra.http.converter.HttpMessageConverter;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.http.converter.OAuth2ErrorHttpMessageConverter;
import infra.security.oauth2.server.authorization.OAuth2TokenType;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2TokenRevocationAuthenticationToken;
import infra.security.oauth2.server.authorization.client.RegisteredClient;
import infra.security.oauth2.server.authorization.client.TestRegisteredClients;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.WebAuthenticationDetails;
import infra.test.mock.http.client.MockClientHttpResponse;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link OAuth2TokenRevocationEndpointFilter}.
 *
 * @author Vivek Babu
 * @author Joe Grandja
 */
public class OAuth2TokenRevocationEndpointFilterTests {

  private static final String DEFAULT_TOKEN_REVOCATION_ENDPOINT_URI = "/oauth2/revoke";

  private AuthenticationManager authenticationManager;

  private OAuth2TokenRevocationEndpointFilter filter;

  private final HttpMessageConverter<OAuth2Error> errorHttpResponseConverter = new OAuth2ErrorHttpMessageConverter();

  @BeforeEach
  public void setUp() {
    this.authenticationManager = mock(AuthenticationManager.class);
    this.filter = new OAuth2TokenRevocationEndpointFilter(this.authenticationManager);
  }

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void constructorWhenAuthenticationManagerNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> new OAuth2TokenRevocationEndpointFilter(null))
            .withMessage("authenticationManager is required");
  }

  @Test
  public void constructorWhenTokenRevocationEndpointUriNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> new OAuth2TokenRevocationEndpointFilter(this.authenticationManager, null))
            .withMessage("tokenRevocationEndpointUri cannot be empty");
  }

  @Test
  public void setAuthenticationDetailsSourceWhenNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> this.filter.setAuthenticationDetailsSource(null))
            .withMessage("authenticationDetailsSource is required");
  }

  @Test
  public void setAuthenticationConverterWhenNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> this.filter.setAuthenticationConverter(null))
            .withMessage("authenticationConverter is required");
  }

  @Test
  public void setAuthenticationSuccessHandlerWhenNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> this.filter.setAuthenticationSuccessHandler(null))
            .withMessage("authenticationSuccessHandler is required");
  }

  @Test
  public void setAuthenticationFailureHandlerWhenNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> this.filter.setAuthenticationFailureHandler(null))
            .withMessage("authenticationFailureHandler is required");
  }

  @Test
  public void doFilterWhenNotTokenRevocationRequestThenNotProcessed() throws Exception {
    String requestUri = "/path";
    MockRequest request = new MockRequest("POST", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenTokenRevocationRequestGetThenNotProcessed() throws Exception {
    String requestUri = DEFAULT_TOKEN_REVOCATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenTokenRevocationRequestMissingTokenThenInvalidRequestError() throws Exception {
    doFilterWhenTokenRevocationRequestInvalidParameterThenError(OAuth2ParameterNames.TOKEN,
            OAuth2ErrorCodes.INVALID_REQUEST, (request) -> request.removeParameter(OAuth2ParameterNames.TOKEN));
  }

  @Test
  public void doFilterWhenTokenRevocationRequestMultipleTokenThenInvalidRequestError() throws Exception {
    doFilterWhenTokenRevocationRequestInvalidParameterThenError(OAuth2ParameterNames.TOKEN,
            OAuth2ErrorCodes.INVALID_REQUEST,
            (request) -> request.addParameter(OAuth2ParameterNames.TOKEN, "token-2"));
  }

  @Test
  public void doFilterWhenTokenRevocationRequestMultipleTokenTypeHintThenInvalidRequestError() throws Exception {
    doFilterWhenTokenRevocationRequestInvalidParameterThenError(OAuth2ParameterNames.TOKEN_TYPE_HINT,
            OAuth2ErrorCodes.INVALID_REQUEST, (request) -> request
                    .addParameter(OAuth2ParameterNames.TOKEN_TYPE_HINT, OAuth2TokenType.ACCESS_TOKEN.getValue()));
  }

  @Test
  public void doFilterWhenTokenRevocationRequestValidThenSuccessResponse() throws Exception {
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    Authentication clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());
    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));
    OAuth2TokenRevocationAuthenticationToken tokenRevocationAuthentication = new OAuth2TokenRevocationAuthenticationToken(
            accessToken, clientPrincipal);

    given(this.authenticationManager.authenticate(any())).willReturn(tokenRevocationAuthentication);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createTokenRevocationRequest();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);
    verify(this.authenticationManager).authenticate(any());

    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
  }

  @Test
  public void doFilterWhenCustomAuthenticationDetailsSourceThenUsed() throws Exception {
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    Authentication clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());

    MockRequest request = createTokenRevocationRequest();

    AuthenticationDetailsSource<ServerHttpExchange, WebAuthenticationDetails> authenticationDetailsSource = mock(
            AuthenticationDetailsSource.class);
    WebAuthenticationDetails webAuthenticationDetails = new WebAuthenticationDetails(new MockServerHttpExchange(request));
    given(authenticationDetailsSource.buildDetails(any())).willReturn(webAuthenticationDetails);
    this.filter.setAuthenticationDetailsSource(authenticationDetailsSource);

    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));
    OAuth2TokenRevocationAuthenticationToken tokenRevocationAuthentication = new OAuth2TokenRevocationAuthenticationToken(
            accessToken, clientPrincipal);

    given(this.authenticationManager.authenticate(any())).willReturn(tokenRevocationAuthentication);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(authenticationDetailsSource).buildDetails(any());
  }

  @Test
  public void doFilterWhenCustomAuthenticationConverterThenUsed() throws Exception {
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    Authentication clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());
    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));
    OAuth2TokenRevocationAuthenticationToken tokenRevocationAuthentication = new OAuth2TokenRevocationAuthenticationToken(
            accessToken, clientPrincipal);

    AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);
    given(authenticationConverter.convert(any())).willReturn(tokenRevocationAuthentication);
    this.filter.setAuthenticationConverter(authenticationConverter);

    given(this.authenticationManager.authenticate(any())).willReturn(tokenRevocationAuthentication);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createTokenRevocationRequest();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(authenticationConverter).convert(any());
  }

  @Test
  public void doFilterWhenCustomAuthenticationSuccessHandlerThenUsed() throws Exception {
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    Authentication clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());

    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));

    OAuth2TokenRevocationAuthenticationToken tokenRevocationAuthentication = new OAuth2TokenRevocationAuthenticationToken(
            accessToken, clientPrincipal);

    AuthenticationSuccessHandler authenticationSuccessHandler = mock(AuthenticationSuccessHandler.class);
    this.filter.setAuthenticationSuccessHandler(authenticationSuccessHandler);

    given(this.authenticationManager.authenticate(any())).willReturn(tokenRevocationAuthentication);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createTokenRevocationRequest();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(authenticationSuccessHandler).onAuthenticationSuccess(any(), any());
  }

  @Test
  public void doFilterWhenCustomAuthenticationFailureHandlerThenUsed() throws Exception {
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    Authentication clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());

    AuthenticationFailureHandler authenticationFailureHandler = mock(AuthenticationFailureHandler.class);
    this.filter.setAuthenticationFailureHandler(authenticationFailureHandler);

    given(this.authenticationManager.authenticate(any())).willThrow(OAuth2AuthenticationException.class);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createTokenRevocationRequest();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(authenticationFailureHandler).onAuthenticationFailure(any(), any());
  }

  private void doFilterWhenTokenRevocationRequestInvalidParameterThenError(String parameterName, String errorCode,
          Consumer<MockRequest> requestConsumer) throws Exception {

    MockRequest request = createTokenRevocationRequest();
    requestConsumer.accept(request);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
    OAuth2Error error = readError(response);
    assertThat(error.getErrorCode()).isEqualTo(errorCode);
    assertThat(error.getDescription()).isEqualTo("OAuth 2.0 Token Revocation Parameter: " + parameterName);
  }

  private OAuth2Error readError(MockResponse response) throws Exception {
    MockClientHttpResponse httpResponse = new MockClientHttpResponse(response.getContentAsByteArray(),
            HttpStatus.valueOf(response.getStatus()));
    return this.errorHttpResponseConverter.read(OAuth2Error.class, httpResponse);
  }

  private static MockRequest createTokenRevocationRequest() {
    MockRequest request = new MockRequest("POST", DEFAULT_TOKEN_REVOCATION_ENDPOINT_URI);

    request.addParameter(OAuth2ParameterNames.TOKEN, "token");
    request.addParameter(OAuth2ParameterNames.TOKEN_TYPE_HINT, OAuth2TokenType.ACCESS_TOKEN.getValue());

    return request;
  }

}
