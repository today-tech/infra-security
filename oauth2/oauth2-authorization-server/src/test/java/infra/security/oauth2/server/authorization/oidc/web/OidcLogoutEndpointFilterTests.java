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

package infra.security.oauth2.server.authorization.oidc.web;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import infra.http.HttpStatus;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;

import java.util.function.Consumer;

import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.AuthenticationServiceException;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.AuthenticationException;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.server.authorization.client.RegisteredClient;
import infra.security.oauth2.server.authorization.client.TestRegisteredClients;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link OidcLogoutEndpointFilter}.
 *
 * @author Joe Grandja
 */
public class OidcLogoutEndpointFilterTests {

  private static final String DEFAULT_OIDC_LOGOUT_ENDPOINT_URI = "/connect/logout";

  private AuthenticationManager authenticationManager;

  private OidcLogoutEndpointFilter filter;

  private TestingAuthenticationToken principal;

  @BeforeEach
  public void setUp() {
    this.authenticationManager = mock(AuthenticationManager.class);
    this.filter = new OidcLogoutEndpointFilter(this.authenticationManager);
    this.principal = new TestingAuthenticationToken("principal", "credentials");
    this.principal.setAuthenticated(true);
    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(this.principal);
    SecurityContextHolder.setContext(securityContext);
  }

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void constructorWhenAuthenticationManagerNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new OidcLogoutEndpointFilter(null))
            .withMessage("authenticationManager is required");
  }

  @Test
  public void constructorWhenLogoutEndpointUriNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> new OidcLogoutEndpointFilter(this.authenticationManager, null))
            .withMessage("logoutEndpointUri cannot be empty");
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
  public void doFilterWhenNotLogoutRequestThenNotProcessed() throws Exception {
    String requestUri = "/path";
    MockRequest request = new MockRequest("GET", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenLogoutRequestMissingIdTokenHintThenInvalidRequestError() throws Exception {
    doFilterWhenRequestInvalidParameterThenError(
            createLogoutRequest(TestRegisteredClients.registeredClient().build()), "id_token_hint",
            OAuth2ErrorCodes.INVALID_REQUEST, (request) -> request.removeParameter("id_token_hint"));
  }

  @Test
  public void doFilterWhenLogoutRequestMultipleIdTokenHintThenInvalidRequestError() throws Exception {
    doFilterWhenRequestInvalidParameterThenError(
            createLogoutRequest(TestRegisteredClients.registeredClient().build()), "id_token_hint",
            OAuth2ErrorCodes.INVALID_REQUEST, (request) -> request.addParameter("id_token_hint", "id-token-2"));
  }

  @Test
  public void doFilterWhenLogoutRequestMultipleClientIdThenInvalidRequestError() throws Exception {
    doFilterWhenRequestInvalidParameterThenError(
            createLogoutRequest(TestRegisteredClients.registeredClient().build()), OAuth2ParameterNames.CLIENT_ID,
            OAuth2ErrorCodes.INVALID_REQUEST,
            (request) -> request.addParameter(OAuth2ParameterNames.CLIENT_ID, "client-2"));
  }

  @Test
  public void doFilterWhenLogoutRequestMultiplePostLogoutRedirectUriThenInvalidRequestError() throws Exception {
    doFilterWhenRequestInvalidParameterThenError(
            createLogoutRequest(TestRegisteredClients.registeredClient().build()), "post_logout_redirect_uri",
            OAuth2ErrorCodes.INVALID_REQUEST,
            (request) -> request.addParameter("post_logout_redirect_uri", "https://example.com/callback-4"));
  }

  @Test
  public void doFilterWhenLogoutRequestMultipleStateThenInvalidRequestError() throws Exception {
    doFilterWhenRequestInvalidParameterThenError(
            createLogoutRequest(TestRegisteredClients.registeredClient().build()), OAuth2ParameterNames.STATE,
            OAuth2ErrorCodes.INVALID_REQUEST,
            (request) -> request.addParameter(OAuth2ParameterNames.STATE, "state-2"));
  }

  private void doFilterWhenRequestInvalidParameterThenError(MockRequest request, String parameterName,
          String errorCode, Consumer<MockRequest> requestConsumer) throws Exception {

    requestConsumer.accept(request);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
    assertThat(response.getErrorMessage())
            .isEqualTo("[" + errorCode + "] OpenID Connect 1.0 Logout Request Parameter: " + parameterName);
  }

  @Test
  public void doFilterWhenLogoutRequestAuthenticationExceptionThenErrorResponse() throws Exception {
    OAuth2Error error = new OAuth2Error("errorCode", "errorDescription", "errorUri");
    given(this.authenticationManager.authenticate(any())).willThrow(new OAuth2AuthenticationException(error));

    MockRequest request = createLogoutRequest(TestRegisteredClients.registeredClient().build());
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(this.authenticationManager).authenticate(any());
    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
    assertThat(response.getErrorMessage()).isEqualTo(error.toString());
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isSameAs(this.principal);
  }

  @Test
  public void doFilterWhenCustomAuthenticationConverterThenUsed() throws Exception {
    OidcLogoutAuthenticationToken authentication = new OidcLogoutAuthenticationToken("id-token", this.principal,
            null, null, null, null);

    AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);
    given(authenticationConverter.convert(any())).willReturn((authentication));
    this.filter.setAuthenticationConverter(authenticationConverter);

    given(this.authenticationManager.authenticate(any())).willReturn((authentication));

    MockRequest request = createLogoutRequest(TestRegisteredClients.registeredClient().build());
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(authenticationConverter).convert(any());
    verify(this.authenticationManager).authenticate(any());
    verifyNoInteractions(filterChain);
  }

  @Test
  public void doFilterWhenCustomAuthenticationSuccessHandlerThenUsed() throws Exception {
    OidcLogoutAuthenticationToken authentication = new OidcLogoutAuthenticationToken("id-token", this.principal,
            null, null, null, null);

    AuthenticationSuccessHandler authenticationSuccessHandler = mock(AuthenticationSuccessHandler.class);
    this.filter.setAuthenticationSuccessHandler(authenticationSuccessHandler);

    given(this.authenticationManager.authenticate(any())).willReturn((authentication));

    MockRequest request = createLogoutRequest(TestRegisteredClients.registeredClient().build());
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.filter.doFilter(context, filterChain);

    context.flush();

    verify(this.authenticationManager).authenticate(any());
    verify(authenticationSuccessHandler).onAuthenticationSuccess(any(), same(authentication));
    verifyNoInteractions(filterChain);
  }

  @Test
  public void doFilterWhenCustomAuthenticationFailureHandlerThenUsed() throws Exception {
    AuthenticationFailureHandler authenticationFailureHandler = mock(AuthenticationFailureHandler.class);
    this.filter.setAuthenticationFailureHandler(authenticationFailureHandler);

    given(this.authenticationManager.authenticate(any()))
            .willThrow(new AuthenticationServiceException("AuthenticationServiceException"));

    MockRequest request = createLogoutRequest(TestRegisteredClients.registeredClient().build());
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    ArgumentCaptor<AuthenticationException> authenticationExceptionCaptor = ArgumentCaptor.forClass(AuthenticationException.class);
    verify(this.authenticationManager).authenticate(any());
    verify(authenticationFailureHandler).onAuthenticationFailure(any(), authenticationExceptionCaptor.capture());
    verifyNoInteractions(filterChain);

    assertThat(authenticationExceptionCaptor.getValue()).isInstanceOf(OAuth2AuthenticationException.class)
            .extracting((ex) -> ((OAuth2AuthenticationException) ex).getError())
            .satisfies((error) -> {
              assertThat(error.getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_REQUEST);
              assertThat(error.getDescription()).contains("AuthenticationServiceException");
            });
  }

  @Test
  public void doFilterWhenLogoutRequestAuthenticatedThenLogout() throws Exception {
    MockRequest request = createLogoutRequest(TestRegisteredClients.registeredClient().build());
    MockSession session = (MockSession) request.getSession(true);

    OidcLogoutAuthenticationToken authentication = new OidcLogoutAuthenticationToken("id-token", this.principal,
            session.getId(), null, null, null);

    given(this.authenticationManager.authenticate(any())).willReturn((authentication));

    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(this.authenticationManager).authenticate(any());
    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.FOUND.value());
    assertThat(response.getRedirectedUrl()).isEqualTo("/");
    assertThat(session.isInvalid()).isTrue();
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void doFilterWhenLogoutRequestAuthenticatedWithPostLogoutRedirectUriThenPostLogoutRedirect()
          throws Exception {
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    MockRequest request = createLogoutRequest(registeredClient);
    MockSession session = (MockSession) request.getSession(true);

    String postLogoutRedirectUri = registeredClient.getPostLogoutRedirectUris().iterator().next();
    String state = "state-1";
    OidcLogoutAuthenticationToken authentication = new OidcLogoutAuthenticationToken("id-token", this.principal,
            session.getId(), registeredClient.getClientId(), postLogoutRedirectUri, state);
    authentication.setAuthenticated(true);

    given(this.authenticationManager.authenticate(any())).willReturn((authentication));

    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(this.authenticationManager).authenticate(any());
    verifyNoInteractions(filterChain);

    assertThat(response.getStatus()).isEqualTo(HttpStatus.FOUND.value());
    assertThat(response.getRedirectedUrl()).isEqualTo(postLogoutRedirectUri + "?state=" + state);
    assertThat(session.isInvalid()).isTrue();
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  private static MockRequest createLogoutRequest(RegisteredClient registeredClient) {
    String requestUri = DEFAULT_OIDC_LOGOUT_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);

    request.addParameter("id_token_hint", "id-token");
    request.addParameter(OAuth2ParameterNames.CLIENT_ID, registeredClient.getClientId());
    request.addParameter("post_logout_redirect_uri",
            registeredClient.getPostLogoutRedirectUris().iterator().next());
    request.addParameter(OAuth2ParameterNames.STATE, "state");

    return request;
  }

}
