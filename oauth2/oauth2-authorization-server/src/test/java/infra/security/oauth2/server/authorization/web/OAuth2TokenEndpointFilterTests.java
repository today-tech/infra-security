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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.oauth2.server.authorization.web;

import org.assertj.core.api.InstanceOfAssertFactories;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;

import infra.http.HttpStatus;
import infra.http.converter.HttpMessageConverter;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.OAuth2RefreshToken;
import infra.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import infra.security.oauth2.core.http.converter.OAuth2ErrorHttpMessageConverter;
import infra.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken;
import infra.security.oauth2.server.authorization.client.RegisteredClient;
import infra.security.oauth2.server.authorization.client.TestRegisteredClients;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.WebAuthenticationDetails;
import infra.test.mock.http.client.MockClientHttpResponse;
import infra.util.StringUtils;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockServerHttpExchange;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link OAuth2TokenEndpointFilter}.
 *
 * @author Madhu Bhat
 * @author Joe Grandja
 * @author Daniel Garnier-Moiroux
 */
public class OAuth2TokenEndpointFilterTests {

  private static final String DEFAULT_TOKEN_ENDPOINT_URI = "/oauth2/token";

  private static final String REMOTE_ADDRESS = "192.0.2.1";

  private static final String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

  private AuthenticationManager authenticationManager;

  private OAuth2TokenEndpointFilter filter;

  private final HttpMessageConverter<OAuth2Error> errorHttpResponseConverter = new OAuth2ErrorHttpMessageConverter();

  private final HttpMessageConverter<OAuth2AccessTokenResponse> accessTokenHttpResponseConverter = new OAuth2AccessTokenResponseHttpMessageConverter();

  @BeforeEach
  public void setUp() {
    this.authenticationManager = mock(AuthenticationManager.class);
    this.filter = new OAuth2TokenEndpointFilter(this.authenticationManager);
  }

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void constructorWhenAuthenticationManagerNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> new OAuth2TokenEndpointFilter(null, "tokenEndpointUri"))
            .withMessage("authenticationManager is required");
  }

  @Test
  public void constructorWhenTokenEndpointUriNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> new OAuth2TokenEndpointFilter(this.authenticationManager, null))
            .withMessage("tokenEndpointUri cannot be empty");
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
  public void doFilterWhenNotTokenRequestThenNotProcessed() throws Exception {
    String requestUri = "/path";
    MockRequest request = new MockRequest("POST", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenTokenRequestGetThenNotProcessed() throws Exception {
    String requestUri = DEFAULT_TOKEN_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenTokenRequestMissingGrantTypeThenInvalidRequestError() throws Exception {
    MockRequest request = createAuthorizationCodeTokenRequest(
            TestRegisteredClients.registeredClient().build());
    request.removeParameter(OAuth2ParameterNames.GRANT_TYPE);

    doFilterWhenTokenRequestInvalidParameterThenError(OAuth2ParameterNames.GRANT_TYPE,
            OAuth2ErrorCodes.INVALID_REQUEST, request);
  }

  @Test
  public void doFilterWhenTokenRequestMultipleGrantTypeThenInvalidRequestError() throws Exception {
    MockRequest request = createAuthorizationCodeTokenRequest(
            TestRegisteredClients.registeredClient().build());
    request.addParameter(OAuth2ParameterNames.GRANT_TYPE, AuthorizationGrantType.AUTHORIZATION_CODE.getValue());

    doFilterWhenTokenRequestInvalidParameterThenError(OAuth2ParameterNames.GRANT_TYPE,
            OAuth2ErrorCodes.INVALID_REQUEST, request);
  }

  @Test
  public void doFilterWhenTokenRequestInvalidGrantTypeThenUnsupportedGrantTypeError() throws Exception {
    MockRequest request = createAuthorizationCodeTokenRequest(
            TestRegisteredClients.registeredClient().build());
    request.setParameter(OAuth2ParameterNames.GRANT_TYPE, "invalid-grant-type");

    doFilterWhenTokenRequestInvalidParameterThenError(OAuth2ParameterNames.GRANT_TYPE,
            OAuth2ErrorCodes.UNSUPPORTED_GRANT_TYPE, request);
  }

  @Test
  public void doFilterWhenTokenRequestMissingCodeThenInvalidRequestError() throws Exception {
    MockRequest request = createAuthorizationCodeTokenRequest(
            TestRegisteredClients.registeredClient().build());
    request.removeParameter(OAuth2ParameterNames.CODE);

    doFilterWhenTokenRequestInvalidParameterThenError(OAuth2ParameterNames.CODE, OAuth2ErrorCodes.INVALID_REQUEST,
            request);
  }

  @Test
  public void doFilterWhenTokenRequestMultipleCodeThenInvalidRequestError() throws Exception {
    MockRequest request = createAuthorizationCodeTokenRequest(
            TestRegisteredClients.registeredClient().build());
    request.addParameter(OAuth2ParameterNames.CODE, "code-2");

    doFilterWhenTokenRequestInvalidParameterThenError(OAuth2ParameterNames.CODE, OAuth2ErrorCodes.INVALID_REQUEST,
            request);
  }

  @Test
  public void doFilterWhenTokenRequestMultipleRedirectUriThenInvalidRequestError() throws Exception {
    MockRequest request = createAuthorizationCodeTokenRequest(
            TestRegisteredClients.registeredClient().build());
    request.addParameter(OAuth2ParameterNames.REDIRECT_URI, "https://example2.com");

    doFilterWhenTokenRequestInvalidParameterThenError(OAuth2ParameterNames.REDIRECT_URI,
            OAuth2ErrorCodes.INVALID_REQUEST, request);
  }

  @Test
  public void doFilterWhenTokenRequestMultipleDPoPHeaderThenInvalidRequestError() throws Exception {
    MockRequest request = createAuthorizationCodeTokenRequest(
            TestRegisteredClients.registeredClient().build());
    request.addHeader(OAuth2AccessToken.TokenType.DPOP.getValue(), "dpop-proof-jwt");
    request.addHeader(OAuth2AccessToken.TokenType.DPOP.getValue(), "dpop-proof-jwt-2");

    doFilterWhenTokenRequestInvalidParameterThenError(OAuth2AccessToken.TokenType.DPOP.getValue(),
            OAuth2ErrorCodes.INVALID_REQUEST, request);
  }

  @Test
  public void doFilterWhenAuthorizationCodeTokenRequestThenAccessTokenResponse() throws Exception {
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    Authentication clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());
    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));
    OAuth2RefreshToken refreshToken = new OAuth2RefreshToken("refresh-token", Instant.now(),
            Instant.now().plus(Duration.ofDays(1)));
    OAuth2AccessTokenAuthenticationToken accessTokenAuthentication = new OAuth2AccessTokenAuthenticationToken(
            registeredClient, clientPrincipal, accessToken, refreshToken);

    given(this.authenticationManager.authenticate(any())).willReturn(accessTokenAuthentication);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createAuthorizationCodeTokenRequest(registeredClient);
    request.addHeader(OAuth2AccessToken.TokenType.DPOP.getValue(), "dpop-proof-jwt");
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    ArgumentCaptor<OAuth2AuthorizationCodeAuthenticationToken> authorizationCodeAuthenticationCaptor = ArgumentCaptor
            .forClass(OAuth2AuthorizationCodeAuthenticationToken.class);
    verify(this.authenticationManager).authenticate(authorizationCodeAuthenticationCaptor.capture());

    OAuth2AuthorizationCodeAuthenticationToken authorizationCodeAuthentication = authorizationCodeAuthenticationCaptor
            .getValue();
    assertThat(authorizationCodeAuthentication.getCode())
            .isEqualTo(request.getParameter(OAuth2ParameterNames.CODE));
    assertThat(authorizationCodeAuthentication.getPrincipal()).isEqualTo(clientPrincipal);
    assertThat(authorizationCodeAuthentication.getRedirectUri())
            .isEqualTo(request.getParameter(OAuth2ParameterNames.REDIRECT_URI));
    Map<String, Object> expectedAdditionalParameters = new HashMap<>();
    expectedAdditionalParameters.put("custom-param-1", "custom-value-1");
    expectedAdditionalParameters.put("custom-param-2", new String[] { "custom-value-1", "custom-value-2" });
    expectedAdditionalParameters.put("dpop_proof", "dpop-proof-jwt");
    expectedAdditionalParameters.put("dpop_method", "POST");
    expectedAdditionalParameters.put("dpop_target_uri", "http://localhost/oauth2/token");
    assertThat(authorizationCodeAuthentication.getAdditionalParameters())
            .containsExactlyInAnyOrderEntriesOf(expectedAdditionalParameters);
    assertThat(authorizationCodeAuthentication.getDetails())
            .asInstanceOf(InstanceOfAssertFactories.type(WebAuthenticationDetails.class))
            .extracting(WebAuthenticationDetails::getRemoteAddress)
            .isEqualTo(REMOTE_ADDRESS);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
    OAuth2AccessTokenResponse accessTokenResponse = readAccessTokenResponse(response);

    OAuth2AccessToken accessTokenResult = accessTokenResponse.getAccessToken();
    assertThat(accessTokenResult.getTokenType()).isEqualTo(accessToken.getTokenType());
    assertThat(accessTokenResult.getTokenValue()).isEqualTo(accessToken.getTokenValue());
    assertThat(accessTokenResult.getIssuedAt()).isBetween(accessToken.getIssuedAt().minusSeconds(1),
            accessToken.getIssuedAt().plusSeconds(1));
    assertThat(accessTokenResult.getExpiresAt()).isBetween(accessToken.getExpiresAt().minusSeconds(1),
            accessToken.getExpiresAt().plusSeconds(1));
    assertThat(accessTokenResult.getScopes()).isEqualTo(accessToken.getScopes());
    assertThat(accessTokenResponse.getRefreshToken().getTokenValue()).isEqualTo(refreshToken.getTokenValue());
  }

  @Test
  public void doFilterWhenClientCredentialsTokenRequestMultipleScopeThenInvalidRequestError() throws Exception {
    MockRequest request = createClientCredentialsTokenRequest(
            TestRegisteredClients.registeredClient2().build());
    request.addParameter(OAuth2ParameterNames.SCOPE, "profile");

    doFilterWhenTokenRequestInvalidParameterThenError(OAuth2ParameterNames.SCOPE, OAuth2ErrorCodes.INVALID_REQUEST,
            request);
  }

  @Test
  public void doFilterWhenClientCredentialsTokenRequestThenAccessTokenResponse() throws Exception {
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient2().build();
    Authentication clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());
    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));
    OAuth2AccessTokenAuthenticationToken accessTokenAuthentication = new OAuth2AccessTokenAuthenticationToken(
            registeredClient, clientPrincipal, accessToken);

    given(this.authenticationManager.authenticate(any())).willReturn(accessTokenAuthentication);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createClientCredentialsTokenRequest(registeredClient);
    request.addHeader(OAuth2AccessToken.TokenType.DPOP.getValue(), "dpop-proof-jwt");
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    ArgumentCaptor<OAuth2ClientCredentialsAuthenticationToken> clientCredentialsAuthenticationCaptor = ArgumentCaptor
            .forClass(OAuth2ClientCredentialsAuthenticationToken.class);
    verify(this.authenticationManager).authenticate(clientCredentialsAuthenticationCaptor.capture());

    OAuth2ClientCredentialsAuthenticationToken clientCredentialsAuthentication = clientCredentialsAuthenticationCaptor
            .getValue();
    assertThat(clientCredentialsAuthentication.getPrincipal()).isEqualTo(clientPrincipal);
    assertThat(clientCredentialsAuthentication.getScopes()).isEqualTo(registeredClient.getScopes());
    Map<String, Object> expectedAdditionalParameters = new HashMap<>();
    expectedAdditionalParameters.put("custom-param-1", "custom-value-1");
    expectedAdditionalParameters.put("custom-param-2", new String[] { "custom-value-1", "custom-value-2" });
    expectedAdditionalParameters.put("dpop_proof", "dpop-proof-jwt");
    expectedAdditionalParameters.put("dpop_method", "POST");
    expectedAdditionalParameters.put("dpop_target_uri", "http://localhost/oauth2/token");
    assertThat(clientCredentialsAuthentication.getAdditionalParameters())
            .containsExactlyInAnyOrderEntriesOf(expectedAdditionalParameters);
    assertThat(clientCredentialsAuthentication.getDetails())
            .asInstanceOf(InstanceOfAssertFactories.type(WebAuthenticationDetails.class))
            .extracting(WebAuthenticationDetails::getRemoteAddress)
            .isEqualTo(REMOTE_ADDRESS);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
    // For gh-281, check that expires_in is a number
    assertThat(new ObjectMapper().readValue(response.getContentAsByteArray(), Map.class)
            .get(OAuth2ParameterNames.EXPIRES_IN)).isInstanceOf(Number.class);
    OAuth2AccessTokenResponse accessTokenResponse = readAccessTokenResponse(response);

    OAuth2AccessToken accessTokenResult = accessTokenResponse.getAccessToken();
    assertThat(accessTokenResult.getTokenType()).isEqualTo(accessToken.getTokenType());
    assertThat(accessTokenResult.getTokenValue()).isEqualTo(accessToken.getTokenValue());
    assertThat(accessTokenResult.getIssuedAt()).isBetween(accessToken.getIssuedAt().minusSeconds(1),
            accessToken.getIssuedAt().plusSeconds(1));
    assertThat(accessTokenResult.getExpiresAt()).isBetween(accessToken.getExpiresAt().minusSeconds(1),
            accessToken.getExpiresAt().plusSeconds(1));
    assertThat(accessTokenResult.getScopes()).isEqualTo(accessToken.getScopes());
  }

  @Test
  public void doFilterWhenRefreshTokenRequestMissingRefreshTokenThenInvalidRequestError() throws Exception {
    MockRequest request = createRefreshTokenTokenRequest(
            TestRegisteredClients.registeredClient().build());
    request.removeParameter(OAuth2ParameterNames.REFRESH_TOKEN);

    doFilterWhenTokenRequestInvalidParameterThenError(OAuth2ParameterNames.REFRESH_TOKEN,
            OAuth2ErrorCodes.INVALID_REQUEST, request);
  }

  @Test
  public void doFilterWhenRefreshTokenRequestMultipleRefreshTokenThenInvalidRequestError() throws Exception {
    MockRequest request = createRefreshTokenTokenRequest(
            TestRegisteredClients.registeredClient().build());
    request.addParameter(OAuth2ParameterNames.REFRESH_TOKEN, "refresh-token-2");

    doFilterWhenTokenRequestInvalidParameterThenError(OAuth2ParameterNames.REFRESH_TOKEN,
            OAuth2ErrorCodes.INVALID_REQUEST, request);
  }

  @Test
  public void doFilterWhenRefreshTokenRequestMultipleScopeThenInvalidRequestError() throws Exception {
    MockRequest request = createRefreshTokenTokenRequest(
            TestRegisteredClients.registeredClient().build());
    request.addParameter(OAuth2ParameterNames.SCOPE, "profile");

    doFilterWhenTokenRequestInvalidParameterThenError(OAuth2ParameterNames.SCOPE, OAuth2ErrorCodes.INVALID_REQUEST,
            request);
  }

  @Test
  public void doFilterWhenRefreshTokenRequestThenAccessTokenResponse() throws Exception {
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    Authentication clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());
    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));
    OAuth2RefreshToken refreshToken = new OAuth2RefreshToken("refresh-token", Instant.now());
    OAuth2AccessTokenAuthenticationToken accessTokenAuthentication = new OAuth2AccessTokenAuthenticationToken(
            registeredClient, clientPrincipal, accessToken, refreshToken);

    given(this.authenticationManager.authenticate(any())).willReturn(accessTokenAuthentication);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createRefreshTokenTokenRequest(registeredClient);
    request.addHeader(OAuth2AccessToken.TokenType.DPOP.getValue(), "dpop-proof-jwt");
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    ArgumentCaptor<OAuth2RefreshTokenAuthenticationToken> refreshTokenAuthenticationCaptor = ArgumentCaptor
            .forClass(OAuth2RefreshTokenAuthenticationToken.class);
    verify(this.authenticationManager).authenticate(refreshTokenAuthenticationCaptor.capture());

    OAuth2RefreshTokenAuthenticationToken refreshTokenAuthenticationToken = refreshTokenAuthenticationCaptor
            .getValue();
    assertThat(refreshTokenAuthenticationToken.getRefreshToken()).isEqualTo(refreshToken.getTokenValue());
    assertThat(refreshTokenAuthenticationToken.getPrincipal()).isEqualTo(clientPrincipal);
    assertThat(refreshTokenAuthenticationToken.getScopes()).isEqualTo(registeredClient.getScopes());
    Map<String, Object> expectedAdditionalParameters = new HashMap<>();
    expectedAdditionalParameters.put("custom-param-1", "custom-value-1");
    expectedAdditionalParameters.put("custom-param-2", new String[] { "custom-value-1", "custom-value-2" });
    expectedAdditionalParameters.put("dpop_proof", "dpop-proof-jwt");
    expectedAdditionalParameters.put("dpop_method", "POST");
    expectedAdditionalParameters.put("dpop_target_uri", "http://localhost/oauth2/token");
    assertThat(refreshTokenAuthenticationToken.getAdditionalParameters())
            .containsExactlyInAnyOrderEntriesOf(expectedAdditionalParameters);
    assertThat(refreshTokenAuthenticationToken.getDetails())
            .asInstanceOf(InstanceOfAssertFactories.type(WebAuthenticationDetails.class))
            .extracting(WebAuthenticationDetails::getRemoteAddress)
            .isEqualTo(REMOTE_ADDRESS);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
    OAuth2AccessTokenResponse accessTokenResponse = readAccessTokenResponse(response);

    OAuth2AccessToken accessTokenResult = accessTokenResponse.getAccessToken();
    assertThat(accessTokenResult.getTokenType()).isEqualTo(accessToken.getTokenType());
    assertThat(accessTokenResult.getTokenValue()).isEqualTo(accessToken.getTokenValue());
    assertThat(accessTokenResult.getIssuedAt()).isBetween(accessToken.getIssuedAt().minusSeconds(1),
            accessToken.getIssuedAt().plusSeconds(1));
    assertThat(accessTokenResult.getExpiresAt()).isBetween(accessToken.getExpiresAt().minusSeconds(1),
            accessToken.getExpiresAt().plusSeconds(1));
    assertThat(accessTokenResult.getScopes()).isEqualTo(accessToken.getScopes());

    OAuth2RefreshToken refreshTokenResult = accessTokenResponse.getRefreshToken();
    assertThat(refreshTokenResult.getTokenValue()).isEqualTo(refreshToken.getTokenValue());
  }

  @Test
  public void doFilterWhenTokenExchangeRequestThenAccessTokenResponse() throws Exception {
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient()
            .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE)
            .build();
    Authentication clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());
    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));
    OAuth2RefreshToken refreshToken = new OAuth2RefreshToken("refresh-token", Instant.now());
    OAuth2AccessTokenAuthenticationToken accessTokenAuthentication = new OAuth2AccessTokenAuthenticationToken(
            registeredClient, clientPrincipal, accessToken, refreshToken);

    given(this.authenticationManager.authenticate(any())).willReturn(accessTokenAuthentication);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createTokenExchangeTokenRequest(registeredClient);
    request.addHeader(OAuth2AccessToken.TokenType.DPOP.getValue(), "dpop-proof-jwt");
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    ArgumentCaptor<OAuth2TokenExchangeAuthenticationToken> tokenExchangeAuthenticationCaptor = ArgumentCaptor
            .forClass(OAuth2TokenExchangeAuthenticationToken.class);
    verify(this.authenticationManager).authenticate(tokenExchangeAuthenticationCaptor.capture());

    OAuth2TokenExchangeAuthenticationToken tokenExchangeAuthenticationToken = tokenExchangeAuthenticationCaptor
            .getValue();
    assertThat(tokenExchangeAuthenticationToken.getSubjectToken()).isEqualTo("subject-token");
    assertThat(tokenExchangeAuthenticationToken.getSubjectTokenType()).isEqualTo(ACCESS_TOKEN_TYPE);
    assertThat(tokenExchangeAuthenticationToken.getPrincipal()).isEqualTo(clientPrincipal);
    assertThat(tokenExchangeAuthenticationToken.getScopes()).isEqualTo(registeredClient.getScopes());
    Map<String, Object> expectedAdditionalParameters = new HashMap<>();
    expectedAdditionalParameters.put("custom-param-1", "custom-value-1");
    expectedAdditionalParameters.put("custom-param-2", new String[] { "custom-value-1", "custom-value-2" });
    expectedAdditionalParameters.put("dpop_proof", "dpop-proof-jwt");
    expectedAdditionalParameters.put("dpop_method", "POST");
    expectedAdditionalParameters.put("dpop_target_uri", "http://localhost/oauth2/token");
    assertThat(tokenExchangeAuthenticationToken.getAdditionalParameters())
            .containsExactlyInAnyOrderEntriesOf(expectedAdditionalParameters);
    assertThat(tokenExchangeAuthenticationToken.getDetails())
            .asInstanceOf(InstanceOfAssertFactories.type(WebAuthenticationDetails.class))
            .extracting(WebAuthenticationDetails::getRemoteAddress)
            .isEqualTo(REMOTE_ADDRESS);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
    OAuth2AccessTokenResponse accessTokenResponse = readAccessTokenResponse(response);

    OAuth2AccessToken accessTokenResult = accessTokenResponse.getAccessToken();
    assertThat(accessTokenResult.getTokenType()).isEqualTo(accessToken.getTokenType());
    assertThat(accessTokenResult.getTokenValue()).isEqualTo(accessToken.getTokenValue());
    assertThat(accessTokenResult.getIssuedAt()).isBetween(accessToken.getIssuedAt().minusSeconds(1),
            accessToken.getIssuedAt().plusSeconds(1));
    assertThat(accessTokenResult.getExpiresAt()).isBetween(accessToken.getExpiresAt().minusSeconds(1),
            accessToken.getExpiresAt().plusSeconds(1));
    assertThat(accessTokenResult.getScopes()).isEqualTo(accessToken.getScopes());

    OAuth2RefreshToken refreshTokenResult = accessTokenResponse.getRefreshToken();
    assertThat(refreshTokenResult.getTokenValue()).isEqualTo(refreshToken.getTokenValue());
  }

  @Test
  public void doFilterWhenCustomAuthenticationDetailsSourceThenUsed() throws Exception {
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    Authentication clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());

    MockRequest request = createAuthorizationCodeTokenRequest(registeredClient);

    AuthenticationDetailsSource<ServerHttpExchange, WebAuthenticationDetails> authenticationDetailsSource = mock(
            AuthenticationDetailsSource.class);
    WebAuthenticationDetails webAuthenticationDetails = new WebAuthenticationDetails(new MockServerHttpExchange(request));
    given(authenticationDetailsSource.buildDetails(any())).willReturn(webAuthenticationDetails);
    this.filter.setAuthenticationDetailsSource(authenticationDetailsSource);

    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));
    OAuth2AccessTokenAuthenticationToken accessTokenAuthentication = new OAuth2AccessTokenAuthenticationToken(
            registeredClient, clientPrincipal, accessToken);

    given(this.authenticationManager.authenticate(any())).willReturn(accessTokenAuthentication);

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

    OAuth2AuthorizationCodeAuthenticationToken authorizationCodeAuthentication = new OAuth2AuthorizationCodeAuthenticationToken(
            "code", clientPrincipal, null, null);

    AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);
    given(authenticationConverter.convert(any())).willReturn(authorizationCodeAuthentication);
    this.filter.setAuthenticationConverter(authenticationConverter);

    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));
    OAuth2AccessTokenAuthenticationToken accessTokenAuthentication = new OAuth2AccessTokenAuthenticationToken(
            registeredClient, clientPrincipal, accessToken);

    given(this.authenticationManager.authenticate(any())).willReturn(accessTokenAuthentication);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createAuthorizationCodeTokenRequest(registeredClient);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(authenticationConverter).convert(any());
  }

  @Test
  public void doFilterWhenCustomAuthenticationSuccessHandlerThenUsed() throws Exception {
    AuthenticationSuccessHandler authenticationSuccessHandler = mock(AuthenticationSuccessHandler.class);
    this.filter.setAuthenticationSuccessHandler(authenticationSuccessHandler);

    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    Authentication clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());
    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token",
            Instant.now(), Instant.now().plus(Duration.ofHours(1)),
            new HashSet<>(Arrays.asList("scope1", "scope2")));
    OAuth2AccessTokenAuthenticationToken accessTokenAuthentication = new OAuth2AccessTokenAuthenticationToken(
            registeredClient, clientPrincipal, accessToken);

    given(this.authenticationManager.authenticate(any())).willReturn(accessTokenAuthentication);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);

    MockRequest request = createAuthorizationCodeTokenRequest(registeredClient);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(authenticationSuccessHandler).onAuthenticationSuccess(any(), any());
  }

  @Test
  public void doFilterWhenCustomAuthenticationFailureHandlerThenUsed() throws Exception {
    AuthenticationFailureHandler authenticationFailureHandler = mock(AuthenticationFailureHandler.class);
    this.filter.setAuthenticationFailureHandler(authenticationFailureHandler);

    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();

    MockRequest request = createAuthorizationCodeTokenRequest(registeredClient);
    request.removeParameter(OAuth2ParameterNames.GRANT_TYPE);

    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(authenticationFailureHandler).onAuthenticationFailure(any(), any());
  }

  private void doFilterWhenTokenRequestInvalidParameterThenError(String parameterName, String errorCode,
          MockRequest request) throws Exception {

    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
    OAuth2Error error = readError(response);
    assertThat(error.getErrorCode()).isEqualTo(errorCode);
    assertThat(error.getDescription()).isEqualTo("OAuth 2.0 Parameter: " + parameterName);
  }

  private OAuth2Error readError(MockResponse response) throws Exception {
    MockClientHttpResponse httpResponse = new MockClientHttpResponse(response.getContentAsByteArray(),
            HttpStatus.valueOf(response.getStatus()));
    return this.errorHttpResponseConverter.read(OAuth2Error.class, httpResponse);
  }

  private OAuth2AccessTokenResponse readAccessTokenResponse(MockResponse response) throws Exception {
    MockClientHttpResponse httpResponse = new MockClientHttpResponse(response.getContentAsByteArray(),
            HttpStatus.valueOf(response.getStatus()));
    return this.accessTokenHttpResponseConverter.read(OAuth2AccessTokenResponse.class, httpResponse);
  }

  private static MockRequest createAuthorizationCodeTokenRequest(RegisteredClient registeredClient) {
    String[] redirectUris = registeredClient.getRedirectUris().toArray(new String[0]);

    MockRequest request = new MockRequest("POST", DEFAULT_TOKEN_ENDPOINT_URI);
    request.setRemoteAddr(REMOTE_ADDRESS);

    request.addParameter(OAuth2ParameterNames.GRANT_TYPE, AuthorizationGrantType.AUTHORIZATION_CODE.getValue());
    request.addParameter(OAuth2ParameterNames.CODE, "code");
    request.addParameter(OAuth2ParameterNames.REDIRECT_URI, redirectUris[0]);
    // The client does not need to send the client ID param, but we are resilient in
    // case they do
    request.addParameter(OAuth2ParameterNames.CLIENT_ID, registeredClient.getClientId());
    request.addParameter("custom-param-1", "custom-value-1");
    request.addParameter("custom-param-2", "custom-value-1", "custom-value-2");

    return request;
  }

  private static MockRequest createClientCredentialsTokenRequest(RegisteredClient registeredClient) {
    String requestUri = DEFAULT_TOKEN_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);
    request.setRemoteAddr(REMOTE_ADDRESS);

    request.addParameter(OAuth2ParameterNames.GRANT_TYPE, AuthorizationGrantType.CLIENT_CREDENTIALS.getValue());
    request.addParameter(OAuth2ParameterNames.SCOPE,
            StringUtils.collectionToDelimitedString(registeredClient.getScopes(), " "));
    request.addParameter("custom-param-1", "custom-value-1");
    request.addParameter("custom-param-2", "custom-value-1", "custom-value-2");

    return request;
  }

  private static MockRequest createRefreshTokenTokenRequest(RegisteredClient registeredClient) {
    String requestUri = DEFAULT_TOKEN_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);
    request.setRemoteAddr(REMOTE_ADDRESS);

    request.addParameter(OAuth2ParameterNames.GRANT_TYPE, AuthorizationGrantType.REFRESH_TOKEN.getValue());
    request.addParameter(OAuth2ParameterNames.REFRESH_TOKEN, "refresh-token");
    request.addParameter(OAuth2ParameterNames.SCOPE,
            StringUtils.collectionToDelimitedString(registeredClient.getScopes(), " "));
    request.addParameter("custom-param-1", "custom-value-1");
    request.addParameter("custom-param-2", "custom-value-1", "custom-value-2");

    return request;
  }

  private static MockRequest createTokenExchangeTokenRequest(RegisteredClient registeredClient) {
    String requestUri = DEFAULT_TOKEN_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);
    request.setRemoteAddr(REMOTE_ADDRESS);

    request.addParameter(OAuth2ParameterNames.GRANT_TYPE, AuthorizationGrantType.TOKEN_EXCHANGE.getValue());
    request.addParameter(OAuth2ParameterNames.SUBJECT_TOKEN, "subject-token");
    request.addParameter(OAuth2ParameterNames.SUBJECT_TOKEN_TYPE, ACCESS_TOKEN_TYPE);
    request.addParameter(OAuth2ParameterNames.SCOPE,
            StringUtils.collectionToDelimitedString(registeredClient.getScopes(), " "));
    request.addParameter("custom-param-1", "custom-value-1");
    request.addParameter("custom-param-2", "custom-value-1", "custom-value-2");

    return request;
  }

}
