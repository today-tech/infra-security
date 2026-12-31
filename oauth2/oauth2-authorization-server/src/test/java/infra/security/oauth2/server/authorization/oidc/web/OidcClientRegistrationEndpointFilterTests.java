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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Collections;

import infra.http.HttpStatus;
import infra.http.converter.HttpMessageConverter;
import infra.http.uri.UriComponentsBuilder;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationResponseType;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.http.converter.OAuth2ErrorHttpMessageConverter;
import infra.security.oauth2.jose.jws.SignatureAlgorithm;
import infra.security.oauth2.jwt.JwsHeader;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.JwtClaimsSet;
import infra.security.oauth2.jwt.TestJwsHeaders;
import infra.security.oauth2.jwt.TestJwtClaimsSets;
import infra.security.oauth2.server.authorization.oidc.OidcClientRegistration;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcClientRegistrationAuthenticationToken;
import infra.security.oauth2.server.authorization.oidc.http.converter.OidcClientRegistrationHttpMessageConverter;
import infra.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.test.mock.http.client.MockClientHttpRequest;
import infra.test.mock.http.client.MockClientHttpResponse;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link OidcClientRegistrationEndpointFilter}.
 *
 * @author Ovidiu Popa
 * @author Joe Grandja
 * @author Daniel Garnier-Moiroux
 */
public class OidcClientRegistrationEndpointFilterTests {

  private static final String DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI = "/connect/register";

  private AuthenticationManager authenticationManager;

  private OidcClientRegistrationEndpointFilter filter;

  private final HttpMessageConverter<OidcClientRegistration> clientRegistrationHttpMessageConverter = new OidcClientRegistrationHttpMessageConverter();

  private final HttpMessageConverter<OAuth2Error> errorHttpResponseConverter = new OAuth2ErrorHttpMessageConverter();

  @BeforeEach
  public void setup() {
    this.authenticationManager = mock(AuthenticationManager.class);
    this.filter = new OidcClientRegistrationEndpointFilter(this.authenticationManager);
  }

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void constructorWhenAuthenticationManagerNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> new OidcClientRegistrationEndpointFilter(null))
            .withMessage("authenticationManager is required");
  }

  @Test
  public void constructorWhenClientRegistrationEndpointUriNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new OidcClientRegistrationEndpointFilter(this.authenticationManager, null))
            .withMessage("clientRegistrationEndpointUri cannot be empty");
  }

  @Test
  public void setAuthenticationConverterWhenNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setAuthenticationConverter(null))
            .withMessage("authenticationConverter is required");
  }

  @Test
  public void setAuthenticationSuccessHandlerWhenNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setAuthenticationSuccessHandler(null))
            .withMessage("authenticationSuccessHandler is required");
  }

  @Test
  public void setAuthenticationFailureHandlerWhenNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setAuthenticationFailureHandler(null))
            .withMessage("authenticationFailureHandler is required");
  }

  @Test
  public void doFilterWhenNotClientRegistrationRequestThenNotProcessed() throws Exception {
    String requestUri = "/path";
    MockRequest request = new MockRequest("POST", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenClientRegistrationRequestGetThenNotProcessed() throws Exception {
    String requestUri = DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenClientRegistrationRequestInvalidThenInvalidRequestError() throws Exception {
    Jwt jwt = createJwt("client.create");
    JwtAuthenticationToken principal = new JwtAuthenticationToken(jwt,
            AuthorityUtils.createAuthorityList("SCOPE_client.create"));

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(principal);
    SecurityContextHolder.setContext(securityContext);

    String requestUri = DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);
    request.setContent("invalid content".getBytes());
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
    OAuth2Error error = readError(response);
    assertThat(error.getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_REQUEST);
    assertThat(error.getDescription()).startsWith("OpenID Client Registration Error: ");
  }

  @Test
  public void doFilterWhenClientRegistrationRequestInvalidTokenThenUnauthorizedError() throws Exception {
    doFilterWhenClientRegistrationRequestInvalidThenError(OAuth2ErrorCodes.INVALID_TOKEN, HttpStatus.UNAUTHORIZED);
  }

  @Test
  public void doFilterWhenClientRegistrationRequestInsufficientTokenScopeThenForbiddenError() throws Exception {
    doFilterWhenClientRegistrationRequestInvalidThenError(OAuth2ErrorCodes.INSUFFICIENT_SCOPE,
            HttpStatus.FORBIDDEN);
  }

  private void doFilterWhenClientRegistrationRequestInvalidThenError(String errorCode, HttpStatus status) throws Exception {
    Jwt jwt = createJwt("client.create");
    JwtAuthenticationToken principal = new JwtAuthenticationToken(jwt,
            AuthorityUtils.createAuthorityList("SCOPE_client.create"));

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(principal);
    SecurityContextHolder.setContext(securityContext);

    given(this.authenticationManager.authenticate(any())).willThrow(new OAuth2AuthenticationException(errorCode));

    OidcClientRegistration clientRegistrationRequest = OidcClientRegistration.builder()
            .clientName("client-name")
            .redirectUri("https://client.example.com")
            .grantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .grantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
            .scope("scope1")
            .scope("scope2")
            .build();

    MockRequest request = new MockRequest("POST", DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI);
    writeClientRegistrationRequest(request, clientRegistrationRequest);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.filter.doFilter(context, filterChain);
    context.flush();

    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(status.value());
    OAuth2Error error = readError(response);
    assertThat(error.getErrorCode()).isEqualTo(errorCode);
  }

  @Test
  public void doFilterWhenClientRegistrationRequestValidThenSuccessResponse() throws Exception {
    OidcClientRegistration expectedClientRegistrationResponse = createClientRegistration();

    OidcClientRegistration clientRegistrationRequest = OidcClientRegistration.builder()
            .clientName(expectedClientRegistrationResponse.getClientName())
            .redirectUris((redirectUris) -> redirectUris.addAll(expectedClientRegistrationResponse.getRedirectUris()))
            .grantTypes((grantTypes) -> grantTypes.addAll(expectedClientRegistrationResponse.getGrantTypes()))
            .scopes((scopes) -> scopes.addAll(expectedClientRegistrationResponse.getScopes()))
            .build();

    Jwt jwt = createJwt("client.create");
    JwtAuthenticationToken principal = new JwtAuthenticationToken(jwt,
            AuthorityUtils.createAuthorityList("SCOPE_client.create"));

    OidcClientRegistrationAuthenticationToken clientRegistrationAuthenticationResult = new OidcClientRegistrationAuthenticationToken(
            principal, expectedClientRegistrationResponse);

    given(this.authenticationManager.authenticate(any())).willReturn(clientRegistrationAuthenticationResult);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(principal);
    SecurityContextHolder.setContext(securityContext);

    String requestUri = DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);
    writeClientRegistrationRequest(request, clientRegistrationRequest);

    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.CREATED.value());
    OidcClientRegistration clientRegistrationResponse = readClientRegistrationResponse(response);
    assertThat(clientRegistrationResponse.getClientId())
            .isEqualTo(expectedClientRegistrationResponse.getClientId());
    assertThat(clientRegistrationResponse.getClientIdIssuedAt()).isBetween(
            expectedClientRegistrationResponse.getClientIdIssuedAt().minusSeconds(1),
            expectedClientRegistrationResponse.getClientIdIssuedAt().plusSeconds(1));
    assertThat(clientRegistrationResponse.getClientSecret())
            .isEqualTo(expectedClientRegistrationResponse.getClientSecret());
    assertThat(clientRegistrationResponse.getClientSecretExpiresAt())
            .isEqualTo(expectedClientRegistrationResponse.getClientSecretExpiresAt());
    assertThat(clientRegistrationResponse.getClientName())
            .isEqualTo(expectedClientRegistrationResponse.getClientName());
    assertThat(clientRegistrationResponse.getRedirectUris())
            .containsExactlyInAnyOrderElementsOf(expectedClientRegistrationResponse.getRedirectUris());
    assertThat(clientRegistrationResponse.getGrantTypes())
            .containsExactlyInAnyOrderElementsOf(expectedClientRegistrationResponse.getGrantTypes());
    assertThat(clientRegistrationResponse.getResponseTypes())
            .containsExactlyInAnyOrderElementsOf(expectedClientRegistrationResponse.getResponseTypes());
    assertThat(clientRegistrationResponse.getScopes())
            .containsExactlyInAnyOrderElementsOf(expectedClientRegistrationResponse.getScopes());
    assertThat(clientRegistrationResponse.getTokenEndpointAuthenticationMethod())
            .isEqualTo(expectedClientRegistrationResponse.getTokenEndpointAuthenticationMethod());
    assertThat(clientRegistrationResponse.getIdTokenSignedResponseAlgorithm())
            .isEqualTo(expectedClientRegistrationResponse.getIdTokenSignedResponseAlgorithm());
    assertThat(clientRegistrationResponse.getRegistrationAccessToken())
            .isEqualTo(expectedClientRegistrationResponse.getRegistrationAccessToken());
    assertThat(clientRegistrationResponse.getRegistrationClientUrl())
            .isEqualTo(expectedClientRegistrationResponse.getRegistrationClientUrl());
  }

  @Test
  public void doFilterWhenClientConfigurationRequestPutThenNotProcessed() throws Exception {
    String requestUri = DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("PUT", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenClientConfigurationRequestMissingClientIdThenNotProcessed() throws Exception {
    String requestUri = DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenClientConfigurationRequestEmptyClientIdThenNotProcessed() throws Exception {
    String requestUri = DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    request.addParameter(OAuth2ParameterNames.CLIENT_ID, "");
    updateQueryString(request);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenClientConfigurationRequestMultipleClientIdThenInvalidRequestError() throws Exception {
    String requestUri = DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    request.addParameter(OAuth2ParameterNames.CLIENT_ID, "client-id");
    request.addParameter(OAuth2ParameterNames.CLIENT_ID, "client-id2");
    updateQueryString(request);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
    OAuth2Error error = readError(response);
    assertThat(error.getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_REQUEST);
  }

  @Test
  public void doFilterWhenClientConfigurationRequestInvalidTokenThenUnauthorizedError() throws Exception {
    doFilterWhenClientConfigurationRequestInvalidThenError(OAuth2ErrorCodes.INVALID_TOKEN, HttpStatus.UNAUTHORIZED);
  }

  @Test
  public void doFilterWhenClientConfigurationRequestInsufficientScopeThenForbiddenError() throws Exception {
    doFilterWhenClientConfigurationRequestInvalidThenError(OAuth2ErrorCodes.INSUFFICIENT_SCOPE,
            HttpStatus.FORBIDDEN);
  }

  @Test
  public void doFilterWhenClientConfigurationRequestInvalidClientThenUnauthorizedError() throws Exception {
    doFilterWhenClientConfigurationRequestInvalidThenError(OAuth2ErrorCodes.INVALID_CLIENT,
            HttpStatus.UNAUTHORIZED);
  }

  private void doFilterWhenClientConfigurationRequestInvalidThenError(String errorCode, HttpStatus status)
          throws Exception {
    Jwt jwt = createJwt("client.read");
    JwtAuthenticationToken principal = new JwtAuthenticationToken(jwt,
            AuthorityUtils.createAuthorityList("SCOPE_client.read"));

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(principal);
    SecurityContextHolder.setContext(securityContext);

    given(this.authenticationManager.authenticate(any())).willThrow(new OAuth2AuthenticationException(errorCode));

    String requestUri = DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    request.setParameter(OAuth2ParameterNames.CLIENT_ID, "client1");
    updateQueryString(request);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(status.value());
    OAuth2Error error = readError(response);
    assertThat(error.getErrorCode()).isEqualTo(errorCode);
  }

  @Test
  public void doFilterWhenClientConfigurationRequestValidThenSuccessResponse() throws Exception {
    OidcClientRegistration expectedClientRegistrationResponse = createClientRegistration();

    Jwt jwt = createJwt("client.read");
    JwtAuthenticationToken principal = new JwtAuthenticationToken(jwt,
            AuthorityUtils.createAuthorityList("SCOPE_client.read"));

    OidcClientRegistrationAuthenticationToken clientConfigurationAuthenticationResult = new OidcClientRegistrationAuthenticationToken(
            principal, expectedClientRegistrationResponse);

    given(this.authenticationManager.authenticate(any())).willReturn(clientConfigurationAuthenticationResult);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(principal);
    SecurityContextHolder.setContext(securityContext);

    String requestUri = DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    request.setParameter(OAuth2ParameterNames.CLIENT_ID, expectedClientRegistrationResponse.getClientId());
    updateQueryString(request);

    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
    OidcClientRegistration clientRegistrationResponse = readClientRegistrationResponse(response);
    assertThat(clientRegistrationResponse.getClientId())
            .isEqualTo(expectedClientRegistrationResponse.getClientId());
    assertThat(clientRegistrationResponse.getClientIdIssuedAt()).isBetween(
            expectedClientRegistrationResponse.getClientIdIssuedAt().minusSeconds(1),
            expectedClientRegistrationResponse.getClientIdIssuedAt().plusSeconds(1));
    assertThat(clientRegistrationResponse.getClientSecret())
            .isEqualTo(expectedClientRegistrationResponse.getClientSecret());
    assertThat(clientRegistrationResponse.getClientSecretExpiresAt())
            .isEqualTo(expectedClientRegistrationResponse.getClientSecretExpiresAt());
    assertThat(clientRegistrationResponse.getClientName())
            .isEqualTo(expectedClientRegistrationResponse.getClientName());
    assertThat(clientRegistrationResponse.getRedirectUris())
            .containsExactlyInAnyOrderElementsOf(expectedClientRegistrationResponse.getRedirectUris());
    assertThat(clientRegistrationResponse.getGrantTypes())
            .containsExactlyInAnyOrderElementsOf(expectedClientRegistrationResponse.getGrantTypes());
    assertThat(clientRegistrationResponse.getResponseTypes())
            .containsExactlyInAnyOrderElementsOf(expectedClientRegistrationResponse.getResponseTypes());
    assertThat(clientRegistrationResponse.getScopes())
            .containsExactlyInAnyOrderElementsOf(expectedClientRegistrationResponse.getScopes());
    assertThat(clientRegistrationResponse.getTokenEndpointAuthenticationMethod())
            .isEqualTo(expectedClientRegistrationResponse.getTokenEndpointAuthenticationMethod());
    assertThat(clientRegistrationResponse.getIdTokenSignedResponseAlgorithm())
            .isEqualTo(expectedClientRegistrationResponse.getIdTokenSignedResponseAlgorithm());
    assertThat(clientRegistrationResponse.getRegistrationClientUrl())
            .isEqualTo(expectedClientRegistrationResponse.getRegistrationClientUrl());
  }

  @Test
  public void doFilterWhenCustomAuthenticationConverterThenUsed() throws Exception {
    AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);
    this.filter.setAuthenticationConverter(authenticationConverter);

    String requestUri = DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    request.setParameter(OAuth2ParameterNames.CLIENT_ID, "client-id");
    updateQueryString(request);

    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.filter.doFilter(context, filterChain);

    verify(authenticationConverter).convert(context);
  }

  @Test
  public void doFilterWhenCustomAuthenticationSuccessHandlerThenUsed() throws Exception {
    OidcClientRegistration expectedClientRegistrationResponse = createClientRegistration();
    Authentication principal = new TestingAuthenticationToken("principal", "Credentials");

    OidcClientRegistrationAuthenticationToken clientRegistrationAuthenticationResult = new OidcClientRegistrationAuthenticationToken(
            principal, expectedClientRegistrationResponse);

    given(this.authenticationManager.authenticate(any())).willReturn(clientRegistrationAuthenticationResult);
    AuthenticationSuccessHandler successHandler = mock(AuthenticationSuccessHandler.class);
    this.filter.setAuthenticationSuccessHandler(successHandler);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(principal);
    SecurityContextHolder.setContext(securityContext);

    String requestUri = DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    request.setParameter(OAuth2ParameterNames.CLIENT_ID, expectedClientRegistrationResponse.getClientId());
    updateQueryString(request);

    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(successHandler).onAuthenticationSuccess(new MockServerHttpExchange(request, response), clientRegistrationAuthenticationResult);
  }

  @Test
  public void doFilterWhenCustomAuthenticationFailureHandlerThenUsed() throws Exception {
    AuthenticationFailureHandler authenticationFailureHandler = mock(AuthenticationFailureHandler.class);
    this.filter.setAuthenticationFailureHandler(authenticationFailureHandler);

    given(this.authenticationManager.authenticate(any()))
            .willThrow(new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_TOKEN));

    String requestUri = DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    request.setParameter(OAuth2ParameterNames.CLIENT_ID, "client1");
    updateQueryString(request);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    MockServerHttpExchange value = new MockServerHttpExchange(request, response);
    this.filter.doFilter(value, filterChain);

    verify(authenticationFailureHandler).onAuthenticationFailure(eq(value),
            any(OAuth2AuthenticationException.class));
  }

  private static void updateQueryString(MockRequest request) {
    UriComponentsBuilder uriBuilder = UriComponentsBuilder.forURIString(request.getRequestURI());
    request.getParameterMap().forEach((key, values) -> {
      if (values.length > 0) {
        for (String value : values) {
          uriBuilder.queryParam(key, value);
        }
      }
    });
    request.setQueryString(uriBuilder.build().getQuery());
  }

  private OAuth2Error readError(MockResponse response) throws Exception {
    MockClientHttpResponse httpResponse = new MockClientHttpResponse(response.getContentAsByteArray(),
            HttpStatus.valueOf(response.getStatus()));
    return this.errorHttpResponseConverter.read(OAuth2Error.class, httpResponse);
  }

  private void writeClientRegistrationRequest(MockRequest request, OidcClientRegistration clientRegistration) throws Exception {
    MockClientHttpRequest httpRequest = new MockClientHttpRequest();
    this.clientRegistrationHttpMessageConverter.write(clientRegistration, null, httpRequest);
    request.setContent(httpRequest.getBodyAsBytes());
  }

  private OidcClientRegistration readClientRegistrationResponse(MockResponse response) throws Exception {
    MockClientHttpResponse httpResponse = new MockClientHttpResponse(response.getContentAsByteArray(),
            HttpStatus.valueOf(response.getStatus()));
    return this.clientRegistrationHttpMessageConverter.read(OidcClientRegistration.class, httpResponse);
  }

  private static OidcClientRegistration createClientRegistration() {
    return OidcClientRegistration.builder()
            .clientId("client-id")
            .clientIdIssuedAt(Instant.now())
            .clientSecret("client-secret")
            .clientName("client-name")
            .redirectUri("https://client.example.com")
            .grantType(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
            .grantType(AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
            .tokenEndpointAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue())
            .responseType(OAuth2AuthorizationResponseType.CODE.getValue())
            .idTokenSignedResponseAlgorithm(SignatureAlgorithm.RS256.getName())
            .scope("scope1")
            .scope("scope2")
            .registrationClientUrl("https://auth-server:9000/connect/register?client_id=client-id")
            .build();
  }

  private static Jwt createJwt(String scope) {
    JwsHeader jwsHeader = TestJwsHeaders.jwsHeader()
            .build();
    JwtClaimsSet jwtClaimsSet = TestJwtClaimsSets.jwtClaimsSet()
            .claim(OAuth2ParameterNames.SCOPE, Collections.singleton(scope))
            .build();
    return Jwt.withTokenValue("jwt-access-token")
            .headers((headers) -> headers.putAll(jwsHeader.getHeaders()))
            .claims((claims) -> claims.putAll(jwtClaimsSet.getClaims()))
            .build();
  }

}
