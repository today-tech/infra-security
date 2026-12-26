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

package infra.security.web.session;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Answers;

import java.time.Duration;

import infra.http.HttpStatus;
import infra.security.authentication.AuthenticationTrustResolver;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.session.SessionAuthenticationException;
import infra.security.web.authentication.session.SessionAuthenticationStrategy;
import infra.security.web.context.SecurityContextRepository;
import infra.session.Session;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.willThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.withSettings;

/**
 * @author Luke Taylor
 * @author Rob Winch
 * @author Mark Chesney
 */
class SessionManagementFilterTests {

  @BeforeEach
  @AfterEach
  public void clearContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void newSessionShouldNotBeCreatedIfSessionExistsAndUserIsNotAuthenticated() throws Exception {
    SecurityContextRepository repo = mock(SecurityContextRepository.class);
    SessionManagementFilter filter = new SessionManagementFilter(repo);
    ServerHttpExchange request = new MockServerHttpExchange();
    String sessionId = request.getSession().getId();
    filter.doFilter(request, new MockFilterChain());
    assertThat(request.getSession().getId()).isEqualTo(sessionId);
  }

  @Test
  public void strategyIsNotInvokedIfSecurityContextAlreadyExistsForRequest() throws Exception {
    SecurityContextRepository repo = mock(SecurityContextRepository.class);
    SessionAuthenticationStrategy strategy = mock(SessionAuthenticationStrategy.class);
    // mock that repo contains a security context
    given(repo.containsContext(any(ServerHttpExchange.class))).willReturn(true);
    SessionManagementFilter filter = new SessionManagementFilter(repo, strategy);
    ServerHttpExchange request = new MockServerHttpExchange();
    authenticateUser();
    filter.doFilter(request, new MockFilterChain());
    verifyNoMoreInteractions(strategy);
  }

  @Test
  public void strategyIsNotInvokedIfAuthenticationIsNull() throws Exception {
    SecurityContextRepository repo = mock(SecurityContextRepository.class);
    SessionAuthenticationStrategy strategy = mock(SessionAuthenticationStrategy.class);
    SessionManagementFilter filter = new SessionManagementFilter(repo, strategy);
    ServerHttpExchange request = new MockServerHttpExchange();
    filter.doFilter(request, new MockFilterChain());
    verifyNoMoreInteractions(strategy);
  }

  @Test
  public void strategyIsInvokedIfUserIsNewlyAuthenticated() throws Exception {
    SecurityContextRepository repo = mock(SecurityContextRepository.class);
    // repo will return false to containsContext()
    SessionAuthenticationStrategy strategy = mock(SessionAuthenticationStrategy.class);
    SessionManagementFilter filter = new SessionManagementFilter(repo, strategy);
    ServerHttpExchange request = new MockServerHttpExchange();
    authenticateUser();
    filter.doFilter(request, new MockFilterChain());
    verify(strategy).onAuthentication(any(Authentication.class), any(ServerHttpExchange.class)
    );
    // Check that it is only applied once to the request
    filter.doFilter(request, new MockFilterChain());
    verifyNoMoreInteractions(strategy);
  }

  @Test
  public void strategyFailureInvokesFailureHandler() throws Exception {
    SecurityContextRepository repo = mock(SecurityContextRepository.class);
    // repo will return false to containsContext()
    SessionAuthenticationStrategy strategy = mock(SessionAuthenticationStrategy.class);
    AuthenticationFailureHandler failureHandler = mock(AuthenticationFailureHandler.class);
    SessionManagementFilter filter = new SessionManagementFilter(repo, strategy);
    filter.setAuthenticationFailureHandler(failureHandler);
    ServerHttpExchange request = new MockServerHttpExchange();
    MockResponse response = new MockResponse();
    FilterChain fc = mock(FilterChain.class);
    authenticateUser();
    SessionAuthenticationException exception = new SessionAuthenticationException("Failure");
    willThrow(exception).given(strategy)
            .onAuthentication(SecurityContextHolder.getContext().getAuthentication(), request);
    filter.doFilter(request, fc);
    verifyNoMoreInteractions(fc);
    verify(failureHandler).onAuthenticationFailure(request, exception);
  }

  @Test
  public void responseIsRedirectedToTimeoutUrlIfSetAndSessionIsInvalid() throws Exception {
    SecurityContextRepository repo = mock(SecurityContextRepository.class);
    // repo will return false to containsContext()
    SessionAuthenticationStrategy strategy = mock(SessionAuthenticationStrategy.class);
    SessionManagementFilter filter = new SessionManagementFilter(repo, strategy);
    MockRequest request = new MockRequest();
    request.setRequestedSessionId("xxx");
    request.setRequestedSessionIdValid(false);
    MockResponse response = new MockResponse();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, new MockFilterChain());
    assertThat(response.getRedirectedUrl()).isNull();
    // Now set a redirect URL
    request = new MockRequest();
    request.setRequestedSessionId("xxx");
    request.setRequestedSessionIdValid(false);
    SimpleRedirectInvalidSessionStrategy iss = new SimpleRedirectInvalidSessionStrategy("/timedOut");
    iss.setCreateNewSession(true);
    filter.setInvalidSessionStrategy(iss);
    FilterChain fc = mock(FilterChain.class);

    context = new MockServerHttpExchange(request, response);

    Session session = context.getSession();
    session.setMaxIdleTime(Duration.ZERO);
    filter.doFilter(context, fc);

    verifyNoMoreInteractions(fc);
    assertThat(response.getRedirectedUrl()).isEqualTo("/timedOut");
  }

  @Test
  public void responseIsRedirectedToRequestedUrlIfSetAndSessionIsInvalid() throws Exception {
    SecurityContextRepository repo = mock(SecurityContextRepository.class);
    // repo will return false to containsContext()
    SessionAuthenticationStrategy strategy = mock(SessionAuthenticationStrategy.class);
    SessionManagementFilter filter = new SessionManagementFilter(repo, strategy);
    MockRequest request = new MockRequest();
    request.setRequestedSessionId("xxx");
    request.setRequestedSessionIdValid(false);
    MockResponse response = new MockResponse();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, new MockFilterChain());
    assertThat(response.getRedirectedUrl()).isNull();
    // Now set a redirect URL
    request = new MockRequest();
    request.setRequestedSessionId("xxx");
    request.setRequestedSessionIdValid(false);
    request.setRequestURI("/requested");
    RequestedUrlRedirectInvalidSessionStrategy iss = new RequestedUrlRedirectInvalidSessionStrategy();
    iss.setCreateNewSession(true);
    filter.setInvalidSessionStrategy(iss);
    FilterChain fc = mock(FilterChain.class);

    context = new MockServerHttpExchange(request, response);

    Session session = context.getSession();
    session.setMaxIdleTime(Duration.ZERO);
    filter.doFilter(context, fc);

    context.flush();
    verifyNoMoreInteractions(fc);
    assertThat(response.getRedirectedUrl()).isEqualTo("/requested");
  }

  @Test
  public void responseIsRedirectedToRequestedUrlIfContextPathIsSetAndSessionIsInvalid() throws Exception {
    // given
    DefaultRedirectStrategy redirectStrategy = new DefaultRedirectStrategy();
    redirectStrategy.setContextRelative(true);
    RequestedUrlRedirectInvalidSessionStrategy invalidSessionStrategy = new RequestedUrlRedirectInvalidSessionStrategy();
    invalidSessionStrategy.setCreateNewSession(true);
    invalidSessionStrategy.setRedirectStrategy(redirectStrategy);
    SecurityContextRepository securityContextRepository = mock(SecurityContextRepository.class);
    SessionAuthenticationStrategy sessionAuthenticationStrategy = mock(SessionAuthenticationStrategy.class);
    SessionManagementFilter filter = new SessionManagementFilter(securityContextRepository,
            sessionAuthenticationStrategy);
    filter.setInvalidSessionStrategy(invalidSessionStrategy);
    MockRequest request = new MockRequest();
    request.setRequestedSessionId("xxx");
    request.setRequestedSessionIdValid(false);
    request.setRequestURI("/context/requested");
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);

    // when
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);

    Session session = context.getSession();
    session.setMaxIdleTime(Duration.ZERO);
    filter.doFilter(context, chain);

    // then
    verify(securityContextRepository).containsContext(context);
    verifyNoMoreInteractions(securityContextRepository, sessionAuthenticationStrategy, chain);
    assertThat(response.isCommitted()).isTrue();
    assertThat(response.getRedirectedUrl()).isEqualTo("/context/requested");
    assertThat(response.getStatus()).isEqualTo(302);
  }

  @Test
  public void responseIsRedirectedToRequestedUrlIfStatusCodeIsSetAndSessionIsInvalid() throws Exception {
    // given
    DefaultRedirectStrategy redirectStrategy = new DefaultRedirectStrategy();
    redirectStrategy.setStatusCode(HttpStatus.TEMPORARY_REDIRECT);
    RequestedUrlRedirectInvalidSessionStrategy invalidSessionStrategy = new RequestedUrlRedirectInvalidSessionStrategy();
    invalidSessionStrategy.setCreateNewSession(true);
    invalidSessionStrategy.setRedirectStrategy(redirectStrategy);
    SecurityContextRepository securityContextRepository = mock(SecurityContextRepository.class);
    SessionAuthenticationStrategy sessionAuthenticationStrategy = mock(SessionAuthenticationStrategy.class);
    SessionManagementFilter filter = new SessionManagementFilter(securityContextRepository, sessionAuthenticationStrategy);
    filter.setInvalidSessionStrategy(invalidSessionStrategy);
    MockRequest request = new MockRequest();
    request.setRequestedSessionId("xxx");
    request.setRequestedSessionIdValid(false);
    request.setRequestURI("/requested");
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);

    // when
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);

    Session session = context.getSession();
    session.setMaxIdleTime(Duration.ZERO);
    filter.doFilter(context, chain);

    // then
    verify(securityContextRepository).containsContext(context);
    verifyNoMoreInteractions(securityContextRepository, sessionAuthenticationStrategy, chain);
    assertThat(response.getRedirectedUrl()).isEqualTo("/requested");
    assertThat(response.getStatus()).isEqualTo(307);
  }

  @Test
  public void customAuthenticationTrustResolver() throws Exception {
    AuthenticationTrustResolver trustResolver = mock(AuthenticationTrustResolver.class,
            withSettings().defaultAnswer(Answers.CALLS_REAL_METHODS));
    SecurityContextRepository repo = mock(SecurityContextRepository.class);
    SessionManagementFilter filter = new SessionManagementFilter(repo);
    filter.setTrustResolver(trustResolver);
    ServerHttpExchange request = new MockServerHttpExchange();
    authenticateUser();
    filter.doFilter(request, new MockFilterChain());
    verify(trustResolver).isAnonymous(any(Authentication.class));
  }

  @Test
  public void setTrustResolverNull() {
    SecurityContextRepository repo = mock(SecurityContextRepository.class);
    SessionManagementFilter filter = new SessionManagementFilter(repo);
    assertThatIllegalArgumentException().isThrownBy(() -> filter.setTrustResolver(null));
  }

  private void authenticateUser() {
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken("user", "pass", "ROLE_USER"));
  }

}
