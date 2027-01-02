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

import java.io.IOException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;

import infra.http.HttpMethod;
import infra.http.HttpStatus;
import infra.http.converter.HttpMessageConverter;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2DeviceCode;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.OAuth2UserCode;
import infra.security.oauth2.core.endpoint.OAuth2DeviceAuthorizationResponse;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.http.converter.OAuth2DeviceAuthorizationResponseHttpMessageConverter;
import infra.security.oauth2.core.http.converter.OAuth2ErrorHttpMessageConverter;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationRequestAuthenticationToken;
import infra.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import infra.security.oauth2.server.authorization.context.TestAuthorizationServerContext;
import infra.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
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
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link OAuth2DeviceAuthorizationEndpointFilter}.
 *
 * @author Steve Riesenberg
 */
public class OAuth2DeviceAuthorizationEndpointFilterTests {

  private static final String ISSUER_URI = "https://provider.com:8090";

  private static final String REMOTE_ADDRESS = "192.0.2.1";

  private static final String AUTHORIZATION_URI = "/oauth2/device_authorization";

  private static final String VERIFICATION_URI = "/oauth2/device_verification";

  private static final String CLIENT_ID = "client-1";

  private static final String DEVICE_CODE = "EfYu_0jEL";

  private static final String USER_CODE = "BCDF-GHJK";

  private AuthenticationManager authenticationManager;

  private OAuth2DeviceAuthorizationEndpointFilter filter;

  private final HttpMessageConverter<OAuth2DeviceAuthorizationResponse> deviceAuthorizationHttpResponseConverter = new OAuth2DeviceAuthorizationResponseHttpMessageConverter();

  private final HttpMessageConverter<OAuth2Error> errorHttpResponseConverter = new OAuth2ErrorHttpMessageConverter();

  @BeforeEach
  public void setUp() {
    this.authenticationManager = mock(AuthenticationManager.class);
    this.filter = new OAuth2DeviceAuthorizationEndpointFilter(this.authenticationManager);
    mockAuthorizationServerContext();
  }

  @AfterEach
  public void tearDown() {
    SecurityContextHolder.clearContext();
    AuthorizationServerContextHolder.resetContext();
  }

  @Test
  public void constructorWhenAuthenticationMangerIsNullThenThrowIllegalArgumentException() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> new OAuth2DeviceAuthorizationEndpointFilter(null))
				.withMessage("authenticationManager is required");
		// @formatter:on
  }

  @Test
  public void constructorWhenDeviceAuthorizationEndpointUriIsNullThenThrowIllegalArgumentException() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> new OAuth2DeviceAuthorizationEndpointFilter(this.authenticationManager, null))
				.withMessage("deviceAuthorizationEndpointUri cannot be empty");
		// @formatter:on
  }

  @Test
  public void setAuthenticationConverterWhenNullThenThrowIllegalArgumentException() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.filter.setAuthenticationConverter(null))
				.withMessage("authenticationConverter is required");
		// @formatter:on
  }

  @Test
  public void setAuthenticationDetailsSourceWhenNullThenThrowIllegalArgumentException() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.filter.setAuthenticationDetailsSource(null))
				.withMessage("authenticationDetailsSource is required");
		// @formatter:on
  }

  @Test
  public void setAuthenticationSuccessHandlerWhenNullThenThrowIllegalArgumentException() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.filter.setAuthenticationSuccessHandler(null))
				.withMessage("authenticationSuccessHandler is required");
		// @formatter:on
  }

  @Test
  public void setAuthenticationFailureHandlerWhenNullThenThrowIllegalArgumentException() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.filter.setAuthenticationFailureHandler(null))
				.withMessage("authenticationFailureHandler is required");
		// @formatter:on
  }

  @Test
  public void setVerificationUriWhenNullThenThrowIllegalArgumentException() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.filter.setVerificationUri(null))
				.withMessage("verificationUri cannot be empty");
		// @formatter:on
  }

  @Test
  public void doFilterWhenNotDeviceAuthorizationRequestThenNotProcessed() throws Exception {
    MockRequest request = new MockRequest(HttpMethod.GET.name(), "/path");
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    verify(filterChain).doFilter(new MockServerHttpExchange(request, response));
    verifyNoInteractions(this.authenticationManager);
  }

  @Test
  public void doFilterWhenDeviceAuthorizationRequestGetThenNotProcessed() throws Exception {
    MockRequest request = createRequest();
    request.setMethod(HttpMethod.GET.name());
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    verify(filterChain).doFilter(new MockServerHttpExchange(request, response));
    verifyNoInteractions(this.authenticationManager);
  }

  @Test
  public void doFilterWhenDeviceAuthorizationRequestThenDeviceAuthorizationResponse() throws Exception {
    Authentication authenticationResult = createAuthentication();
    given(this.authenticationManager.authenticate(any(Authentication.class))).willReturn(authenticationResult);

    Authentication clientPrincipal = (Authentication) authenticationResult.getPrincipal();
    mockSecurityContext(clientPrincipal);

    MockRequest request = createRequest();
    request.addParameter("custom-param-1", "custom-value-1");
    request.addParameter("custom-param-2", "custom-value-1", "custom-value-2");
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());

    ArgumentCaptor<OAuth2DeviceAuthorizationRequestAuthenticationToken> deviceAuthorizationRequestAuthenticationCaptor = ArgumentCaptor
            .forClass(OAuth2DeviceAuthorizationRequestAuthenticationToken.class);
    verify(this.authenticationManager).authenticate(deviceAuthorizationRequestAuthenticationCaptor.capture());
    verifyNoInteractions(filterChain);

    OAuth2DeviceAuthorizationRequestAuthenticationToken deviceAuthorizationRequestAuthentication = deviceAuthorizationRequestAuthenticationCaptor
            .getValue();
    assertThat(deviceAuthorizationRequestAuthentication.getAuthorizationUri()).endsWith(AUTHORIZATION_URI);
    assertThat(deviceAuthorizationRequestAuthentication.getPrincipal()).isEqualTo(clientPrincipal);
    assertThat(deviceAuthorizationRequestAuthentication.getScopes()).isEmpty();
    assertThat(deviceAuthorizationRequestAuthentication.getAdditionalParameters()).containsExactly(
            Map.entry("custom-param-1", "custom-value-1"),
            Map.entry("custom-param-2", new String[] { "custom-value-1", "custom-value-2" }));
    // @formatter:off
		assertThat(deviceAuthorizationRequestAuthentication.getDetails())
				.asInstanceOf(InstanceOfAssertFactories.type(WebAuthenticationDetails.class))
				.extracting(WebAuthenticationDetails::getRemoteAddress)
				.isEqualTo(REMOTE_ADDRESS);
		// @formatter:on

    OAuth2DeviceAuthorizationResponse deviceAuthorizationResponse = readDeviceAuthorizationResponse(response);
    String verificationUri = ISSUER_URI + VERIFICATION_URI;
    assertThat(deviceAuthorizationResponse.getVerificationUri()).isEqualTo(verificationUri);
    assertThat(deviceAuthorizationResponse.getVerificationUriComplete())
            .isEqualTo("%s?%s=%s".formatted(verificationUri, OAuth2ParameterNames.USER_CODE, USER_CODE));
    OAuth2DeviceCode deviceCode = deviceAuthorizationResponse.getDeviceCode();
    assertThat(deviceCode.getTokenValue()).isEqualTo(DEVICE_CODE);
    assertThat(deviceCode.getExpiresAt()).isAfter(deviceCode.getIssuedAt());
    OAuth2UserCode userCode = deviceAuthorizationResponse.getUserCode();
    assertThat(userCode.getTokenValue()).isEqualTo(USER_CODE);
    assertThat(deviceCode.getExpiresAt()).isAfter(deviceCode.getIssuedAt());
  }

  // gh-1714
  @Test
  public void doFilterWhenDeviceAuthorizationRequestWithContextPathThenVerificationUriIncludesContextPath()
          throws Exception {
    Authentication authenticationResult = createAuthentication();
    given(this.authenticationManager.authenticate(any(Authentication.class))).willReturn(authenticationResult);

    Authentication clientPrincipal = (Authentication) authenticationResult.getPrincipal();
    mockSecurityContext(clientPrincipal);

    MockRequest request = createRequest();
    request.setRequestURI(AUTHORIZATION_URI);

    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());

    verify(this.authenticationManager).authenticate(any(OAuth2DeviceAuthorizationRequestAuthenticationToken.class));
    verifyNoInteractions(filterChain);

    OAuth2DeviceAuthorizationResponse deviceAuthorizationResponse = readDeviceAuthorizationResponse(response);
    String verificationUri = ISSUER_URI + VERIFICATION_URI;
    assertThat(deviceAuthorizationResponse.getVerificationUri()).isEqualTo(verificationUri);
    assertThat(deviceAuthorizationResponse.getVerificationUriComplete())
            .isEqualTo("%s?%s=%s".formatted(verificationUri, OAuth2ParameterNames.USER_CODE, USER_CODE));
  }

  @Test
  public void doFilterWhenInvalidRequestErrorThenBadRequest() throws Exception {
    AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);
    OAuth2AuthenticationException authenticationException = new OAuth2AuthenticationException(
            new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST, "Invalid request", "error-uri"));
    given(authenticationConverter.convert(any(ServerHttpExchange.class))).willThrow(authenticationException);
    this.filter.setAuthenticationConverter(authenticationConverter);

    MockRequest request = createRequest();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.filter.doFilter(context, filterChain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());

    verify(authenticationConverter).convert(context);
    verifyNoInteractions(filterChain, this.authenticationManager);

    OAuth2Error error = readError(response);
    assertThat(error.getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_REQUEST);
    assertThat(error.getDescription()).isEqualTo("Invalid request");
    assertThat(error.getUri()).isEqualTo("error-uri");
  }

  @Test
  public void doFilterWhenCustomDeviceAuthorizationEndpointUriThenUsed() throws Exception {
    Authentication authenticationResult = createAuthentication();
    given(this.authenticationManager.authenticate(any(Authentication.class))).willReturn(authenticationResult);

    Authentication clientPrincipal = (Authentication) authenticationResult.getPrincipal();
    mockSecurityContext(clientPrincipal);

    MockRequest request = createRequest();
    request.setRequestURI("/device");
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter = new OAuth2DeviceAuthorizationEndpointFilter(this.authenticationManager, "/device");
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());

    verify(this.authenticationManager).authenticate(any(Authentication.class));
    verifyNoInteractions(filterChain);
  }

  @Test
  public void doFilterWhenAuthenticationConverterSetThenUsed() throws Exception {
    Authentication authenticationResult = createAuthentication();
    given(this.authenticationManager.authenticate(any(Authentication.class))).willReturn(authenticationResult);

    Authentication clientPrincipal = (Authentication) authenticationResult.getPrincipal();
    mockSecurityContext(clientPrincipal);

    AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);
    OAuth2DeviceAuthorizationRequestAuthenticationToken authenticationRequest = new OAuth2DeviceAuthorizationRequestAuthenticationToken(
            clientPrincipal, AUTHORIZATION_URI, null, null);
    given(authenticationConverter.convert(any(ServerHttpExchange.class))).willReturn(authenticationRequest);
    this.filter.setAuthenticationConverter(authenticationConverter);

    MockRequest request = createRequest();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.filter.doFilter(context, filterChain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());

    verify(authenticationConverter).convert(context);
    verify(this.authenticationManager).authenticate(authenticationRequest);
    verifyNoInteractions(filterChain);
  }

  @Test
  public void doFilterWhenAuthenticationDetailsSourceSetThenUsed() throws Exception {
    Authentication authenticationResult = createAuthentication();
    given(this.authenticationManager.authenticate(any(Authentication.class))).willReturn(authenticationResult);

    Authentication clientPrincipal = (Authentication) authenticationResult.getPrincipal();
    mockSecurityContext(clientPrincipal);

    MockRequest request = createRequest();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    @SuppressWarnings("unchecked")
    AuthenticationDetailsSource<ServerHttpExchange, WebAuthenticationDetails> authenticationDetailsSource = mock(
            AuthenticationDetailsSource.class);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(authenticationDetailsSource.buildDetails(any(ServerHttpExchange.class)))
            .willReturn(new WebAuthenticationDetails(context));
    this.filter.setAuthenticationDetailsSource(authenticationDetailsSource);

    this.filter.doFilter(context, filterChain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());

    verify(this.authenticationManager).authenticate(any(Authentication.class));
    verify(authenticationDetailsSource).buildDetails(context);
    verifyNoInteractions(filterChain);
  }

  @Test
  public void doFilterWhenAuthenticationSuccessHandlerSetThenUsed() throws Exception {
    Authentication authenticationResult = createAuthentication();
    given(this.authenticationManager.authenticate(any(Authentication.class))).willReturn(authenticationResult);

    Authentication clientPrincipal = (Authentication) authenticationResult.getPrincipal();
    mockSecurityContext(clientPrincipal);

    AuthenticationSuccessHandler authenticationSuccessHandler = mock(AuthenticationSuccessHandler.class);
    this.filter.setAuthenticationSuccessHandler(authenticationSuccessHandler);

    MockRequest request = createRequest();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());

    verify(this.authenticationManager).authenticate(any(Authentication.class));
    verify(authenticationSuccessHandler).onAuthenticationSuccess(new MockServerHttpExchange(request, response), authenticationResult);
    verifyNoInteractions(filterChain);
  }

  @Test
  public void doFilterWhenAuthenticationFailureHandlerSetThenUsed() throws Exception {
    OAuth2AuthenticationException authenticationException = new OAuth2AuthenticationException(
            OAuth2ErrorCodes.INVALID_REQUEST);
    given(this.authenticationManager.authenticate(any(Authentication.class))).willThrow(authenticationException);

    Authentication clientPrincipal = (Authentication) createAuthentication().getPrincipal();
    mockSecurityContext(clientPrincipal);

    AuthenticationFailureHandler authenticationFailureHandler = mock(AuthenticationFailureHandler.class);
    this.filter.setAuthenticationFailureHandler(authenticationFailureHandler);

    MockRequest request = createRequest();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());

    verify(this.authenticationManager).authenticate(any(Authentication.class));
    verify(authenticationFailureHandler).onAuthenticationFailure(new MockServerHttpExchange(request, response), authenticationException);
    verifyNoInteractions(filterChain);
  }

  private OAuth2DeviceAuthorizationResponse readDeviceAuthorizationResponse(MockResponse response)
          throws IOException {
    MockClientHttpResponse httpResponse = new MockClientHttpResponse(response.getContentAsByteArray(),
            HttpStatus.valueOf(response.getStatus()));
    return this.deviceAuthorizationHttpResponseConverter.read(OAuth2DeviceAuthorizationResponse.class,
            httpResponse);
  }

  private OAuth2Error readError(MockResponse response) throws IOException {
    MockClientHttpResponse httpResponse = new MockClientHttpResponse(response.getContentAsByteArray(),
            HttpStatus.valueOf(response.getStatus()));
    return this.errorHttpResponseConverter.read(OAuth2Error.class, httpResponse);
  }

  private static void mockAuthorizationServerContext() {
    AuthorizationServerSettings authorizationServerSettings = AuthorizationServerSettings.builder().build();
    TestAuthorizationServerContext authorizationServerContext = new TestAuthorizationServerContext(
            authorizationServerSettings, () -> ISSUER_URI);
    AuthorizationServerContextHolder.setContext(authorizationServerContext);
  }

  private static void mockSecurityContext(Authentication clientPrincipal) {
    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(clientPrincipal);
    SecurityContextHolder.setContext(securityContext);
  }

  private static MockRequest createRequest() {
    MockRequest request = new MockRequest();
    request.setMethod(HttpMethod.POST.name());
    request.setRequestURI(AUTHORIZATION_URI);
    request.setRemoteAddr(REMOTE_ADDRESS);
    request.setScheme("https");
    request.setServerName("provider.com");
    request.setServerPort(8090);
    return request;
  }

  private static OAuth2DeviceAuthorizationRequestAuthenticationToken createAuthentication() {
    TestingAuthenticationToken clientPrincipal = new TestingAuthenticationToken(CLIENT_ID, null);
    return new OAuth2DeviceAuthorizationRequestAuthenticationToken(clientPrincipal, null, createDeviceCode(),
            createUserCode());
  }

  private static OAuth2DeviceCode createDeviceCode() {
    Instant issuedAt = Instant.now();
    return new OAuth2DeviceCode(DEVICE_CODE, issuedAt, issuedAt.plus(30, ChronoUnit.MINUTES));
  }

  private static OAuth2UserCode createUserCode() {
    Instant issuedAt = Instant.now();
    return new OAuth2UserCode(USER_CODE, issuedAt, issuedAt.plus(30, ChronoUnit.MINUTES));
  }

}
