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

import java.time.Instant;
import java.util.Collections;

import infra.http.HttpStatus;
import infra.http.converter.HttpMessageConverter;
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
import infra.security.oauth2.jwt.JwsHeader;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.JwtClaimsSet;
import infra.security.oauth2.jwt.TestJwsHeaders;
import infra.security.oauth2.jwt.TestJwtClaimsSets;
import infra.security.oauth2.server.authorization.OAuth2ClientRegistration;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationToken;
import infra.security.oauth2.server.authorization.http.converter.OAuth2ClientRegistrationHttpMessageConverter;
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
 * Tests for {@link OAuth2ClientRegistrationEndpointFilter}.
 *
 * @author Joe Grandja
 */
public class OAuth2ClientRegistrationEndpointFilterTests {

  private static final String DEFAULT_OAUTH2_CLIENT_REGISTRATION_ENDPOINT_URI = "/oauth2/register";

  private AuthenticationManager authenticationManager;

  private OAuth2ClientRegistrationEndpointFilter filter;

  private final HttpMessageConverter<OAuth2ClientRegistration> clientRegistrationHttpMessageConverter = new OAuth2ClientRegistrationHttpMessageConverter();

  private final HttpMessageConverter<OAuth2Error> errorHttpResponseConverter = new OAuth2ErrorHttpMessageConverter();

  @BeforeEach
  public void setup() {
    this.authenticationManager = mock(AuthenticationManager.class);
    this.filter = new OAuth2ClientRegistrationEndpointFilter(this.authenticationManager);
  }

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void constructorWhenAuthenticationManagerNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> new OAuth2ClientRegistrationEndpointFilter(null))
            .withMessage("authenticationManager is required");
  }

  @Test
  public void constructorWhenClientRegistrationEndpointUriNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new OAuth2ClientRegistrationEndpointFilter(this.authenticationManager, null))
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
    String requestUri = DEFAULT_OAUTH2_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenClientRegistrationRequestInvalidThenInvalidRequestError() throws Exception {
    String requestUri = DEFAULT_OAUTH2_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);
    request.setContent("invalid content".getBytes());
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
    OAuth2Error error = readError(response);
    assertThat(error.getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_REQUEST);
    assertThat(error.getDescription()).startsWith("OAuth 2.0 Client Registration Error: ");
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

  private void doFilterWhenClientRegistrationRequestInvalidThenError(String errorCode, HttpStatus status)
          throws Exception {
    Jwt jwt = createJwt("client.create");
    JwtAuthenticationToken principal = new JwtAuthenticationToken(jwt,
            AuthorityUtils.createAuthorityList("SCOPE_client.create"));

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(principal);
    SecurityContextHolder.setContext(securityContext);

    given(this.authenticationManager.authenticate(any())).willThrow(new OAuth2AuthenticationException(errorCode));

    // @formatter:off
		OAuth2ClientRegistration clientRegistrationRequest = OAuth2ClientRegistration.builder()
				.clientName("client-name")
				.redirectUri("https://client.example.com")
				.grantType(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
				.grantType(AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
				.scope("scope1")
				.scope("scope2")
				.build();
		// @formatter:on

    String requestUri = DEFAULT_OAUTH2_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);
    writeClientRegistrationRequest(request, clientRegistrationRequest);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(status.value());
    OAuth2Error error = readError(response);
    assertThat(error.getErrorCode()).isEqualTo(errorCode);
  }

  @Test
  public void doFilterWhenClientRegistrationRequestValidThenSuccessResponse() throws Exception {
    // @formatter:off
		OAuth2ClientRegistration expectedClientRegistrationResponse = createClientRegistration();

		OAuth2ClientRegistration clientRegistrationRequest = OAuth2ClientRegistration.builder()
				.clientName(expectedClientRegistrationResponse.getClientName())
				.redirectUris((redirectUris) -> redirectUris.addAll(expectedClientRegistrationResponse.getRedirectUris()))
				.grantTypes((grantTypes) -> grantTypes.addAll(expectedClientRegistrationResponse.getGrantTypes()))
				.scopes((scopes) -> scopes.addAll(expectedClientRegistrationResponse.getScopes()))
				.build();
		// @formatter:on

    Jwt jwt = createJwt("client.create");
    JwtAuthenticationToken principal = new JwtAuthenticationToken(jwt,
            AuthorityUtils.createAuthorityList("SCOPE_client.create"));

    OAuth2ClientRegistrationAuthenticationToken clientRegistrationAuthenticationResult = new OAuth2ClientRegistrationAuthenticationToken(
            principal, expectedClientRegistrationResponse);

    given(this.authenticationManager.authenticate(any())).willReturn(clientRegistrationAuthenticationResult);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(principal);
    SecurityContextHolder.setContext(securityContext);

    String requestUri = DEFAULT_OAUTH2_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);
    writeClientRegistrationRequest(request, clientRegistrationRequest);

    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.CREATED.value());
    OAuth2ClientRegistration clientRegistrationResponse = readClientRegistrationResponse(response);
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
  }

  @Test
  public void doFilterWhenCustomAuthenticationConverterThenUsed() throws Exception {
    AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);
    this.filter.setAuthenticationConverter(authenticationConverter);

    String requestUri = DEFAULT_OAUTH2_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.filter.doFilter(context, filterChain);
    verify(authenticationConverter).convert(context);
  }

  @Test
  public void doFilterWhenCustomAuthenticationSuccessHandlerThenUsed() throws Exception {
    OAuth2ClientRegistration expectedClientRegistrationResponse = createClientRegistration();
    Authentication principal = new TestingAuthenticationToken("principal", "Credentials");

    OAuth2ClientRegistrationAuthenticationToken clientRegistrationAuthenticationResult = new OAuth2ClientRegistrationAuthenticationToken(
            principal, expectedClientRegistrationResponse);

    given(this.authenticationManager.authenticate(any())).willReturn(clientRegistrationAuthenticationResult);
    AuthenticationSuccessHandler successHandler = mock(AuthenticationSuccessHandler.class);
    this.filter.setAuthenticationSuccessHandler(successHandler);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(principal);
    SecurityContextHolder.setContext(securityContext);

    // @formatter:off
		OAuth2ClientRegistration clientRegistrationRequest = OAuth2ClientRegistration.builder()
				.clientName("client-name")
				.redirectUri("https://client.example.com")
				.grantType(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
				.grantType(AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
				.scope("scope1")
				.scope("scope2")
				.build();
		// @formatter:on

    String requestUri = DEFAULT_OAUTH2_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);
    writeClientRegistrationRequest(request, clientRegistrationRequest);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(successHandler).onAuthenticationSuccess(new MockServerHttpExchange(request, response), clientRegistrationAuthenticationResult);
  }

  @Test
  public void doFilterWhenCustomAuthenticationFailureHandlerThenUsed() throws Exception {
    AuthenticationFailureHandler authenticationFailureHandler = mock(AuthenticationFailureHandler.class);
    this.filter.setAuthenticationFailureHandler(authenticationFailureHandler);

    String requestUri = DEFAULT_OAUTH2_CLIENT_REGISTRATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);
    request.setContent("invalid content".getBytes());
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.filter.doFilter(context, filterChain);

    verify(authenticationFailureHandler).onAuthenticationFailure(eq(context),
            any(OAuth2AuthenticationException.class));
  }

  private OAuth2Error readError(MockResponse response) throws Exception {
    MockClientHttpResponse httpResponse = new MockClientHttpResponse(response.getContentAsByteArray(),
            HttpStatus.valueOf(response.getStatus()));
    return this.errorHttpResponseConverter.read(OAuth2Error.class, httpResponse);
  }

  private void writeClientRegistrationRequest(MockRequest request,
          OAuth2ClientRegistration clientRegistration) throws Exception {
    MockClientHttpRequest httpRequest = new MockClientHttpRequest();
    this.clientRegistrationHttpMessageConverter.write(clientRegistration, null, httpRequest);
    request.setContent(httpRequest.getBodyAsBytes());
  }

  private OAuth2ClientRegistration readClientRegistrationResponse(MockResponse response) throws Exception {
    MockClientHttpResponse httpResponse = new MockClientHttpResponse(response.getContentAsByteArray(),
            HttpStatus.valueOf(response.getStatus()));
    return this.clientRegistrationHttpMessageConverter.read(OAuth2ClientRegistration.class, httpResponse);
  }

  private static OAuth2ClientRegistration createClientRegistration() {
    // @formatter:off
		return OAuth2ClientRegistration.builder()
				.clientId("client-id")
				.clientIdIssuedAt(Instant.now())
				.clientSecret("client-secret")
				.clientName("client-name")
				.redirectUri("https://client.example.com")
				.grantType(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
				.grantType(AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
				.tokenEndpointAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue())
				.responseType(OAuth2AuthorizationResponseType.CODE.getValue())
				.scope("scope1")
				.scope("scope2")
				.build();
		// @formatter:on
  }

  private static Jwt createJwt(String scope) {
    // @formatter:off
		JwsHeader jwsHeader = TestJwsHeaders.jwsHeader()
				.build();
		JwtClaimsSet jwtClaimsSet = TestJwtClaimsSets.jwtClaimsSet()
				.claim(OAuth2ParameterNames.SCOPE, Collections.singleton(scope))
				.build();
		Jwt jwt = Jwt.withTokenValue("jwt-access-token")
				.headers((headers) -> headers.putAll(jwsHeader.getHeaders()))
				.claims((claims) -> claims.putAll(jwtClaimsSet.getClaims()))
				.build();
		// @formatter:on
    return jwt;
  }

}
