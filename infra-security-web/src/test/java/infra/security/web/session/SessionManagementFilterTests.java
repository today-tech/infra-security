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
import infra.session.config.CookieProperties;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.api.Cookie;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.willThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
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
    InvalidSessionStrategy invalidSessionStrategy = mock(InvalidSessionStrategy.class);
    filter.setInvalidSessionStrategy(invalidSessionStrategy);
    ServerHttpExchange request = new MockServerHttpExchange();
    String sessionId = request.getSession().getId();
    FilterChain chain = mock(FilterChain.class);
    filter.doFilter(request, chain);
    verify(chain).doFilter(request);
    verifyNoInteractions(invalidSessionStrategy);
    assertThat(request.getSession(false).getId()).isEqualTo(sessionId);
  }

  @Test
  void sessionCookieWithoutMatchingSessionDoesNotTriggerExpiredSessionHandling() throws Exception {
    SessionManagementFilter filter = new SessionManagementFilter(mock(SecurityContextRepository.class));
    InvalidSessionStrategy invalidSessionStrategy = mock(InvalidSessionStrategy.class);
    filter.setInvalidSessionStrategy(invalidSessionStrategy);
    MockRequest request = new MockRequest("GET", "/requested");
    request.setCookies(new Cookie(CookieProperties.DEFAULT_COOKIE_NAME, "unknown"));
    MockServerHttpExchange exchange = new MockServerHttpExchange(request);
    FilterChain chain = mock(FilterChain.class);

    filter.doFilter(exchange, chain);

    verify(chain).doFilter(exchange);
    verifyNoInteractions(invalidSessionStrategy);
    assertThat(exchange.getSession(false)).isNull();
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
  void expiredSessionWithoutInvalidSessionStrategyContinuesFilterChain() throws Exception {
    SessionManagementFilter filter = new SessionManagementFilter(mock(SecurityContextRepository.class));
    MockServerHttpExchange exchange = exchangeWithExpiredSession("/requested");
    FilterChain chain = mock(FilterChain.class);

    filter.doFilter(exchange, chain);

    verify(chain).doFilter(exchange);
    assertThat(exchange.getResponse().getRedirectedUrl()).isNull();
  }

  @Test
  void expiredSessionRedirectsToConfiguredTimeoutUrl() throws Exception {
    SessionManagementFilter filter = new SessionManagementFilter(mock(SecurityContextRepository.class));
    filter.setInvalidSessionStrategy(new SimpleRedirectInvalidSessionStrategy("/timedOut"));
    MockServerHttpExchange exchange = exchangeWithExpiredSession("/requested");
    FilterChain chain = mock(FilterChain.class);

    filter.doFilter(exchange, chain);

    verifyNoInteractions(chain);
    assertThat(exchange.getResponse().getRedirectedUrl()).isEqualTo("/timedOut");
  }

  @Test
  void expiredSessionRedirectsToRequestedUrl() throws Exception {
    SessionManagementFilter filter = new SessionManagementFilter(mock(SecurityContextRepository.class));
    filter.setInvalidSessionStrategy(new RequestedUrlRedirectInvalidSessionStrategy());
    MockServerHttpExchange exchange = exchangeWithExpiredSession("/requested");
    FilterChain chain = mock(FilterChain.class);

    filter.doFilter(exchange, chain);

    verifyNoInteractions(chain);
    assertThat(exchange.getResponse().getRedirectedUrl()).isEqualTo("/requested");
  }

  @Test
  void expiredSessionPreservesRequestPathWithContextRelativeRedirect() throws Exception {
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
    MockServerHttpExchange context = exchangeWithExpiredSession("/context/requested");
    FilterChain chain = mock(FilterChain.class);

    // when
    filter.doFilter(context, chain);

    // then
    verify(securityContextRepository).containsContext(context);
    verifyNoMoreInteractions(securityContextRepository, sessionAuthenticationStrategy, chain);
    assertThat(context.getResponse().isCommitted()).isTrue();
    assertThat(context.getResponse().getRedirectedUrl()).isEqualTo("/context/requested");
    assertThat(context.getResponse().getStatus()).isEqualTo(302);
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
    MockServerHttpExchange context = exchangeWithExpiredSession("/requested");
    FilterChain chain = mock(FilterChain.class);

    // when
    filter.doFilter(context, chain);

    // then
    verify(securityContextRepository).containsContext(context);
    verifyNoMoreInteractions(securityContextRepository, sessionAuthenticationStrategy, chain);
    assertThat(context.getResponse().getRedirectedUrl()).isEqualTo("/requested");
    assertThat(context.getResponse().getStatus()).isEqualTo(307);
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

  private static MockServerHttpExchange exchangeWithExpiredSession(String uri) {
    MockServerHttpExchange exchange = new MockServerHttpExchange(new MockRequest("GET", uri));
    exchange.getSession().setMaxIdleTime(Duration.ZERO);
    return exchange;
  }

  private void authenticateUser() {
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken("user", "pass", "ROLE_USER"));
  }

}
