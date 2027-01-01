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

package infra.security.web.access.intercept;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.function.Supplier;

import infra.security.access.AccessDeniedException;
import infra.security.authentication.AuthenticationCredentialsNotFoundException;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authorization.AuthenticatedAuthorizationManager;
import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationEventPublisher;
import infra.security.authorization.AuthorizationManager;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.willThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link AuthorizationFilter}.
 *
 * @author Evgeniy Cheban
 */
public class AuthorizationFilterTests {

  private static final String ALREADY_FILTERED_ATTRIBUTE_NAME = "infra.security.web.access.intercept.AuthorizationFilter.APPLIED";

  private AuthorizationFilter filter;

  private AuthorizationManager<ServerHttpExchange> authorizationManager;

  private MockRequest request = new MockRequest();

  private final MockResponse response = new MockResponse();

  private final FilterChain chain = new MockFilterChain();

  @BeforeEach
  public void setup() {
    this.authorizationManager = mock(AuthorizationManager.class);
    this.filter = new AuthorizationFilter(this.authorizationManager);
  }

  @AfterEach
  public void tearDown() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void filterWhenAuthorizationManagerVerifyPassesThenNextFilter() throws Exception {
    AuthorizationManager<ServerHttpExchange> mockAuthorizationManager = mock(AuthorizationManager.class);
    given(mockAuthorizationManager.authorize(any(Supplier.class), any(ServerHttpExchange.class)))
            .willReturn(new AuthorizationDecision(true));
    AuthorizationFilter filter = new AuthorizationFilter(mockAuthorizationManager);
    TestingAuthenticationToken authenticationToken = new TestingAuthenticationToken("user", "password");

    SecurityContextHolderStrategy strategy = mock(SecurityContextHolderStrategy.class);
    given(strategy.getContext()).willReturn(new SecurityContextImpl(authenticationToken));
    filter.setSecurityContextHolderStrategy(strategy);

    MockRequest mockRequest = new MockRequest(null, "/path");
    MockResponse mockResponse = new MockResponse();
    FilterChain mockFilterChain = mock(FilterChain.class);

    MockServerHttpExchange request = new MockServerHttpExchange(mockRequest, mockResponse);
    filter.doFilter(request, mockFilterChain);

    ArgumentCaptor<Supplier<Authentication>> authenticationCaptor = ArgumentCaptor.forClass(Supplier.class);
    verify(mockAuthorizationManager).authorize(authenticationCaptor.capture(), eq(request));
    Supplier<Authentication> authentication = authenticationCaptor.getValue();
    assertThat(authentication.get()).isEqualTo(authenticationToken);

    verify(mockFilterChain).doFilter(request);
    verify(strategy).getContext();
  }

  @Test
  public void filterWhenAuthorizationManagerVerifyThrowsAccessDeniedExceptionThenStopFilterChain() {
    AuthorizationManager<ServerHttpExchange> mockAuthorizationManager = mock(AuthorizationManager.class);
    AuthorizationFilter filter = new AuthorizationFilter(mockAuthorizationManager);
    TestingAuthenticationToken authenticationToken = new TestingAuthenticationToken("user", "password");

    SecurityContext securityContext = new SecurityContextImpl();
    securityContext.setAuthentication(authenticationToken);
    SecurityContextHolder.setContext(securityContext);

    MockRequest mockRequest = new MockRequest(null, "/path");
    MockResponse mockResponse = new MockResponse();
    FilterChain mockFilterChain = mock(FilterChain.class);
    MockServerHttpExchange request = new MockServerHttpExchange(mockRequest, mockResponse);
    willThrow(new AccessDeniedException("Access Denied")).given(mockAuthorizationManager)
            .authorize(any(), eq(request));

    assertThatExceptionOfType(AccessDeniedException.class)
            .isThrownBy(() -> filter.doFilter(request, mockFilterChain))
            .withMessage("Access Denied");

    ArgumentCaptor<Supplier<Authentication>> authenticationCaptor = ArgumentCaptor.forClass(Supplier.class);
    verify(mockAuthorizationManager).authorize(authenticationCaptor.capture(), eq(request));
    Supplier<Authentication> authentication = authenticationCaptor.getValue();
    assertThat(authentication.get()).isEqualTo(authenticationToken);

    verifyNoInteractions(mockFilterChain);
  }

  @Test
  public void filterWhenAuthenticationNullThenAuthenticationCredentialsNotFoundException() {
    AuthorizationFilter filter = new AuthorizationFilter(AuthenticatedAuthorizationManager.authenticated());
    MockRequest mockRequest = new MockRequest(null, "/path");
    MockResponse mockResponse = new MockResponse();
    FilterChain mockFilterChain = mock(FilterChain.class);
    MockServerHttpExchange request = new MockServerHttpExchange(mockRequest, mockResponse);
    assertThatExceptionOfType(AuthenticationCredentialsNotFoundException.class)
            .isThrownBy(() -> filter.doFilter(request, mockFilterChain))
            .withMessage("An Authentication object was not found in the SecurityContext");

    verifyNoInteractions(mockFilterChain);
  }

  @Test
  public void getAuthorizationManager() {
    AuthorizationManager<ServerHttpExchange> authorizationManager = mock(AuthorizationManager.class);
    AuthorizationFilter authorizationFilter = new AuthorizationFilter(authorizationManager);
    assertThat(authorizationFilter.getAuthorizationManager()).isSameAs(authorizationManager);
  }

  @Test
  public void configureWhenAuthorizationEventPublisherIsNullThenIllegalArgument() {
    AuthorizationManager<ServerHttpExchange> authorizationManager = mock(AuthorizationManager.class);
    AuthorizationFilter authorizationFilter = new AuthorizationFilter(authorizationManager);
    assertThatIllegalArgumentException().isThrownBy(() -> authorizationFilter.setAuthorizationEventPublisher(null))
            .withMessage("eventPublisher is required");
  }

  @Test
  public void doFilterWhenAuthorizationEventPublisherThenUses() throws Exception {
    AuthorizationFilter authorizationFilter = new AuthorizationFilter(
            AuthenticatedAuthorizationManager.authenticated());
    MockRequest mockRequest = new MockRequest(null, "/path");
    MockResponse mockResponse = new MockResponse();
    FilterChain mockFilterChain = mock(FilterChain.class);

    SecurityContext securityContext = new SecurityContextImpl();
    securityContext.setAuthentication(new TestingAuthenticationToken("user", "password", "ROLE_USER"));
    SecurityContextHolder.setContext(securityContext);
    MockServerHttpExchange request = new MockServerHttpExchange(mockRequest, mockResponse);
    AuthorizationEventPublisher eventPublisher = mock(AuthorizationEventPublisher.class);
    authorizationFilter.setAuthorizationEventPublisher(eventPublisher);
    authorizationFilter.doFilter(request, mockFilterChain);
    verify(eventPublisher).publishAuthorizationEvent(any(Supplier.class), any(ServerHttpExchange.class),
            any(AuthorizationDecision.class));
  }

  @Test
  public void errorRequestRequiresItsOwnAuthorization() throws Exception {
    MockServerHttpExchange initial = new MockServerHttpExchange(new MockRequest("GET", "/path"));
    MockServerHttpExchange error = new MockServerHttpExchange(new MockRequest("GET", "/error"));
    given(this.authorizationManager.authorize(any(), eq(initial))).willReturn(new AuthorizationDecision(true));
    given(this.authorizationManager.authorize(any(), eq(error))).willReturn(new AuthorizationDecision(false));
    FilterChain chain = mock(FilterChain.class);

    this.filter.doFilter(initial, chain);
    verify(chain).doFilter(initial);
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(() -> this.filter.doFilter(error, chain));
    verify(chain, never()).doFilter(error);
  }

  @Test
  public void doFilterWhenObserveOncePerRequestTrueAndIsAppliedThenNotInvoked() throws Exception {
    setIsAppliedTrue();
    this.filter.setObserveOncePerRequest(true);
    this.filter.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    verifyNoInteractions(this.authorizationManager);
  }

  @Test
  public void doFilterWhenObserveOncePerRequestTrueAndNotAppliedThenInvoked() throws Exception {
    this.filter.setObserveOncePerRequest(true);
    this.filter.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    verify(this.authorizationManager).authorize(any(), any());
  }

  @Test
  public void doFilterWhenObserveOncePerRequestFalseAndIsAppliedThenInvoked() throws Exception {
    setIsAppliedTrue();
    this.filter.setObserveOncePerRequest(false);
    this.filter.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    verify(this.authorizationManager).authorize(any(), any());
  }

  @Test
  public void doFilterWhenObserveOncePerRequestFalseAndNotAppliedThenInvoked() throws Exception {
    this.filter.setObserveOncePerRequest(false);
    this.filter.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    verify(this.authorizationManager).authorize(any(), any());
  }

  @Test
  public void doFilterWhenFilterThenRemoveAlreadyFilteredAttribute() throws Exception {
    this.request = spy(MockRequest.class);
    this.filter.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    verify(this.request).setAttribute(ALREADY_FILTERED_ATTRIBUTE_NAME, Boolean.TRUE);
    assertThat(this.request.getAttribute(ALREADY_FILTERED_ATTRIBUTE_NAME)).isNull();
  }

  @Test
  public void authorizesExchangeDuringAsyncProcessing() throws Exception {
    this.request.setAsyncSupported(true);
    MockServerHttpExchange exchange = new MockServerHttpExchange(this.request, this.response);
    exchange.asyncRequest().startAsync();
    try {
      assertThat(exchange.isConcurrentHandlingStarted()).isTrue();
      this.filter.doFilter(exchange, this.chain);
      verify(this.authorizationManager).authorize(any(), eq(exchange));
    }
    finally {
      this.request.getAsyncContext().complete();
    }
  }

  @Test
  public void filterWhenObserveOncePerRequestDefaultThenFalse() {
    assertThat(this.filter.isObserveOncePerRequest()).isFalse();
  }

  private void setIsAppliedTrue() {
    this.request.setAttribute(ALREADY_FILTERED_ATTRIBUTE_NAME, Boolean.TRUE);
  }

}
