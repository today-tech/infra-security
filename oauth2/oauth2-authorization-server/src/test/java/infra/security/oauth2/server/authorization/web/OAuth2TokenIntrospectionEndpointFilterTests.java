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
import org.mockito.ArgumentCaptor;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;

import infra.http.HttpStatus;
import infra.http.converter.HttpMessageConverter;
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
import infra.security.oauth2.server.authorization.OAuth2TokenIntrospection;
import infra.security.oauth2.server.authorization.OAuth2TokenType;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationToken;
import infra.security.oauth2.server.authorization.client.RegisteredClient;
import infra.security.oauth2.server.authorization.client.TestRegisteredClients;
import infra.security.oauth2.server.authorization.http.converter.OAuth2TokenIntrospectionHttpMessageConverter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.test.mock.http.client.MockClientHttpResponse;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.entry;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link OAuth2TokenIntrospectionEndpointFilter}.
 *
 * @author Gerardo Roza
 * @author Joe Grandja
 */
public class OAuth2TokenIntrospectionEndpointFilterTests {

  private static final String DEFAULT_TOKEN_INTROSPECTION_ENDPOINT_URI = "/oauth2/introspect";

  private AuthenticationManager authenticationManager;

  private OAuth2TokenIntrospectionEndpointFilter filter;

  private final HttpMessageConverter<OAuth2TokenIntrospection> tokenIntrospectionHttpResponseConverter = new OAuth2TokenIntrospectionHttpMessageConverter();

  private final HttpMessageConverter<OAuth2Error> errorHttpResponseConverter = new OAuth2ErrorHttpMessageConverter();

  @BeforeEach
  public void setUp() {
    this.authenticationManager = mock(AuthenticationManager.class);
    this.filter = new OAuth2TokenIntrospectionEndpointFilter(this.authenticationManager);
  }

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void constructorWhenAuthenticationManagerNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> new OAuth2TokenIntrospectionEndpointFilter(null))
            .withMessage("authenticationManager is required");
  }

  @Test
  public void constructorWhenTokenIntrospectionEndpointUriNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> new OAuth2TokenIntrospectionEndpointFilter(this.authenticationManager, null))
            .withMessage("tokenIntrospectionEndpointUri cannot be empty");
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
  public void doFilterWhenNotTokenIntrospectionRequestThenNotProcessed() throws Exception {
    String requestUri = "/path";
    MockRequest request = new MockRequest("POST", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenTokenIntrospectionRequestGetThenNotProcessed() throws Exception {
    String requestUri = DEFAULT_TOKEN_INTROSPECTION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenTokenIntrospectionRequestMissingTokenThenInvalidRequestError() throws Exception {
    MockRequest request = createTokenIntrospectionRequest("token",
            OAuth2TokenType.ACCESS_TOKEN.getValue());
    request.removeParameter(OAuth2ParameterNames.TOKEN);

    doFilterWhenTokenIntrospectionRequestInvalidParameterThenError(OAuth2ParameterNames.TOKEN,
            OAuth2ErrorCodes.INVALID_REQUEST, request);
  }

  @Test
  public void doFilterWhenTokenIntrospectionRequestMultipleTokenThenInvalidRequestError() throws Exception {
    MockRequest request = createTokenIntrospectionRequest("token",
            OAuth2TokenType.ACCESS_TOKEN.getValue());
    request.addParameter(OAuth2ParameterNames.TOKEN, "other-token");

    doFilterWhenTokenIntrospectionRequestInvalidParameterThenError(OAuth2ParameterNames.TOKEN,
            OAuth2ErrorCodes.INVALID_REQUEST, request);
  }

  @Test
  public void doFilterWhenTokenIntrospectionRequestMultipleTokenTypeHintThenInvalidRequestError() throws Exception {
    MockRequest request = createTokenIntrospectionRequest("token",
            OAuth2TokenType.ACCESS_TOKEN.getValue());
    request.addParameter(OAuth2ParameterNames.TOKEN_TYPE_HINT, OAuth2TokenType.ACCESS_TOKEN.getValue());

    doFilterWhenTokenIntrospectionRequestInvalidParameterThenError(OAuth2ParameterNames.TOKEN_TYPE_HINT,
            OAuth2ErrorCodes.INVALID_REQUEST, request);
  }

  @Test
  public void doFilterWhenTokenIntrospectionRequestValidThenSuccessResponse() throws Exception {
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    Authentication clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());
    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));
    // @formatter:off
		OAuth2TokenIntrospection tokenClaims = OAuth2TokenIntrospection.builder(true)
				.clientId("authorized-client-id")
				.username("authorizing-username")
				.issuedAt(accessToken.getIssuedAt())
				.expiresAt(accessToken.getExpiresAt())
				.scopes((scopes) -> scopes.addAll(accessToken.getScopes()))
				.tokenType(accessToken.getTokenType().getValue())
				.notBefore(accessToken.getIssuedAt())
				.subject("authorizing-subject")
				.audience("authorized-client-id")
				.issuer("https://provider.com")
				.id("jti")
				.build();
		// @formatter:on
    OAuth2TokenIntrospectionAuthenticationToken tokenIntrospectionAuthenticationResult = new OAuth2TokenIntrospectionAuthenticationToken(
            accessToken.getTokenValue(), clientPrincipal, tokenClaims);

    given(this.authenticationManager.authenticate(any())).willReturn(tokenIntrospectionAuthenticationResult);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createTokenIntrospectionRequest(accessToken.getTokenValue(),
            OAuth2TokenType.ACCESS_TOKEN.getValue());
    request.addParameter("custom-param-1", "custom-value-1");
    request.addParameter("custom-param-2", "custom-value-1", "custom-value-2");

    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    ArgumentCaptor<OAuth2TokenIntrospectionAuthenticationToken> tokenIntrospectionAuthentication = ArgumentCaptor
            .forClass(OAuth2TokenIntrospectionAuthenticationToken.class);

    verifyNoInteractions(filterChain);
    verify(this.authenticationManager).authenticate(tokenIntrospectionAuthentication.capture());

    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
    assertThat(tokenIntrospectionAuthentication.getValue().getAdditionalParameters()).contains(
            entry("custom-param-1", "custom-value-1"),
            entry("custom-param-2", new String[] { "custom-value-1", "custom-value-2" }));

    OAuth2TokenIntrospection tokenIntrospectionResponse = readTokenIntrospectionResponse(response);
    assertThat(tokenIntrospectionResponse.isActive()).isEqualTo(tokenClaims.isActive());
    assertThat(tokenIntrospectionResponse.getClientId()).isEqualTo(tokenClaims.getClientId());
    assertThat(tokenIntrospectionResponse.getUsername()).isEqualTo(tokenClaims.getUsername());
    assertThat(tokenIntrospectionResponse.getIssuedAt()).isBetween(tokenClaims.getIssuedAt().minusSeconds(1),
            tokenClaims.getIssuedAt().plusSeconds(1));
    assertThat(tokenIntrospectionResponse.getExpiresAt()).isBetween(tokenClaims.getExpiresAt().minusSeconds(1),
            tokenClaims.getExpiresAt().plusSeconds(1));
    assertThat(tokenIntrospectionResponse.getScopes()).containsExactlyInAnyOrderElementsOf(tokenClaims.getScopes());
    assertThat(tokenIntrospectionResponse.getTokenType()).isEqualTo(tokenClaims.getTokenType());
    assertThat(tokenIntrospectionResponse.getNotBefore()).isBetween(tokenClaims.getNotBefore().minusSeconds(1),
            tokenClaims.getNotBefore().plusSeconds(1));
    assertThat(tokenIntrospectionResponse.getSubject()).isEqualTo(tokenClaims.getSubject());
    assertThat(tokenIntrospectionResponse.getAudience())
            .containsExactlyInAnyOrderElementsOf(tokenClaims.getAudience());
    assertThat(tokenIntrospectionResponse.getIssuer()).isEqualTo(tokenClaims.getIssuer());
    assertThat(tokenIntrospectionResponse.getId()).isEqualTo(tokenClaims.getId());
  }

  @Test
  public void doFilterWhenCustomAuthenticationConverterThenUsed() throws Exception {
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    Authentication clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());
    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));
    OAuth2TokenIntrospectionAuthenticationToken tokenIntrospectionAuthentication = new OAuth2TokenIntrospectionAuthenticationToken(
            accessToken.getTokenValue(), clientPrincipal, OAuth2TokenType.ACCESS_TOKEN.getValue(), null);

    AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);
    given(authenticationConverter.convert(any())).willReturn(tokenIntrospectionAuthentication);
    this.filter.setAuthenticationConverter(authenticationConverter);

    given(this.authenticationManager.authenticate(any())).willReturn(tokenIntrospectionAuthentication);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createTokenIntrospectionRequest(accessToken.getTokenValue(),
            OAuth2TokenType.ACCESS_TOKEN.getValue());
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
    OAuth2TokenIntrospectionAuthenticationToken tokenIntrospectionAuthentication = new OAuth2TokenIntrospectionAuthenticationToken(
            accessToken.getTokenValue(), clientPrincipal, OAuth2TokenType.ACCESS_TOKEN.getValue(), null);

    AuthenticationSuccessHandler authenticationSuccessHandler = mock(AuthenticationSuccessHandler.class);
    this.filter.setAuthenticationSuccessHandler(authenticationSuccessHandler);

    given(this.authenticationManager.authenticate(any())).willReturn(tokenIntrospectionAuthentication);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createTokenIntrospectionRequest(accessToken.getTokenValue(),
            OAuth2TokenType.ACCESS_TOKEN.getValue());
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
    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));

    AuthenticationFailureHandler authenticationFailureHandler = mock(AuthenticationFailureHandler.class);
    this.filter.setAuthenticationFailureHandler(authenticationFailureHandler);

    given(this.authenticationManager.authenticate(any())).willThrow(OAuth2AuthenticationException.class);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createTokenIntrospectionRequest(accessToken.getTokenValue(),
            OAuth2TokenType.ACCESS_TOKEN.getValue());
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(authenticationFailureHandler).onAuthenticationFailure(any(), any());
  }

  private void doFilterWhenTokenIntrospectionRequestInvalidParameterThenError(String parameterName, String errorCode,
          MockRequest request) throws Exception {

    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
    OAuth2Error error = readError(response);
    assertThat(error.getErrorCode()).isEqualTo(errorCode);
    assertThat(error.getDescription()).isEqualTo("OAuth 2.0 Token Introspection Parameter: " + parameterName);
  }

  private OAuth2Error readError(MockResponse response) throws Exception {
    MockClientHttpResponse httpResponse = new MockClientHttpResponse(response.getContentAsByteArray(),
            HttpStatus.valueOf(response.getStatus()));
    return this.errorHttpResponseConverter.read(OAuth2Error.class, httpResponse);
  }

  private OAuth2TokenIntrospection readTokenIntrospectionResponse(MockResponse response) throws Exception {
    MockClientHttpResponse httpResponse = new MockClientHttpResponse(response.getContentAsByteArray(),
            HttpStatus.valueOf(response.getStatus()));
    return this.tokenIntrospectionHttpResponseConverter.read(OAuth2TokenIntrospection.class, httpResponse);
  }

  private static MockRequest createTokenIntrospectionRequest(String token, String tokenTypeHint) {
    String requestUri = DEFAULT_TOKEN_INTROSPECTION_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);
    request.addParameter(OAuth2ParameterNames.TOKEN, token);
    request.addParameter(OAuth2ParameterNames.TOKEN_TYPE_HINT, tokenTypeHint);
    return request;
  }

}
