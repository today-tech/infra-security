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

package infra.security.web.concurrent;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Date;
import java.util.List;

import infra.security.MockSecurityContextHolderStrategy;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.session.SessionInformation;
import infra.security.core.session.SessionRegistry;
import infra.security.core.session.SessionRegistryImpl;
import infra.security.web.RedirectStrategy;
import infra.security.web.authentication.logout.LogoutHandler;
import infra.security.web.authentication.logout.SecurityContextLogoutHandler;
import infra.security.web.session.ConcurrentSessionFilter;
import infra.security.web.session.SessionInformationExpiredStrategy;
import infra.security.web.session.SimpleRedirectSessionInformationExpiredStrategy;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Tests {@link ConcurrentSessionFilter}.
 *
 * @author Ben Alex
 * @author Luke Taylor
 * @author Onur Kagan Ozcan
 * @author Gengwu Zhao
 */
public class ConcurrentSessionFilterTests {

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void constructorSessionRegistryWhenSessionRegistryNullThenExceptionThrown() {
    assertThatIllegalArgumentException().isThrownBy(() -> new ConcurrentSessionFilter(null));
  }

  @Test
  @SuppressWarnings("deprecation")
  public void constructorSessionRegistryExpiresUrlWhenInvalidUrlThenExceptionThrown() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new ConcurrentSessionFilter(new SessionRegistryImpl(), "oops"));
  }

  @Test
  @SuppressWarnings("deprecation")
  public void constructorSessionRegistryExpiresUrlWhenSessionRegistryNullThenExceptionThrown() {
    assertThatIllegalArgumentException().isThrownBy(() -> new ConcurrentSessionFilter(null, "/expired"));
  }

  @Test
  public void constructorSessionRegistrySessionInformationExpiredStrategyWhenStrategyIsNullThenThrowsException() {
    assertThatIllegalArgumentException().isThrownBy(
            () -> new ConcurrentSessionFilter(new SessionRegistryImpl(), (SessionInformationExpiredStrategy) null));
  }

  @Test
  public void detectsExpiredSessions() throws Exception {
    // Setup our HTTP request
    MockRequest request = new MockRequest();
    MockSession session = new MockSession();
    request.setSession(session);
    MockResponse response = new MockResponse();
    SessionRegistry registry = new SessionRegistryImpl();
    registry.registerNewSession(session.getId(), "principal");
    registry.getSessionInformation(session.getId()).expireNow();
    // Setup our test fixture and registry to want this session to be expired
    var expiredSessionStrategy = new SimpleRedirectSessionInformationExpiredStrategy("/expired.jsp");
    ConcurrentSessionFilter filter = new ConcurrentSessionFilter(registry, expiredSessionStrategy);
    filter.setLogoutHandlers(new LogoutHandler[] { new SecurityContextLogoutHandler() });
    filter.afterPropertiesSet();
    FilterChain fc = mock(FilterChain.class);
    filter.doFilter(new MockServerHttpExchange(request, response), fc);
    // Expect that the filter chain will not be invoked, as we redirect to expiredUrl
    verifyNoMoreInteractions(fc);
    assertThat(response.getRedirectedUrl()).isEqualTo("/expired.jsp");
  }

  // As above, but with no expiredUrl set.
  @Test
  public void returnsExpectedMessageWhenNoExpiredUrlSet() throws Exception {
    MockRequest request = new MockRequest();
    MockSession session = new MockSession();
    request.setSession(session);
    MockResponse response = new MockResponse();
    SessionRegistry registry = new SessionRegistryImpl();
    registry.registerNewSession(session.getId(), "principal");
    registry.getSessionInformation(session.getId()).expireNow();
    ConcurrentSessionFilter filter = new ConcurrentSessionFilter(registry);
    FilterChain fc = mock(FilterChain.class);
    filter.doFilter(new MockServerHttpExchange(request, response), fc);
    verifyNoMoreInteractions(fc);
    assertThat(response.getContentAsString())
            .isEqualTo("This session has been expired (possibly due to multiple concurrent logins being "
                    + "attempted as the same user).");
  }

  @Test
  public void detectsMissingSessionRegistry() {
    assertThatIllegalArgumentException().isThrownBy(() -> new ConcurrentSessionFilter(null));
  }

  @Test
  public void lastRequestTimeUpdatesCorrectly() throws Exception {
    // Setup our HTTP request
    MockRequest request = new MockRequest();
    MockSession session = new MockSession();
    request.setSession(session);
    MockResponse response = new MockResponse();
    FilterChain fc = mock(FilterChain.class);
    // Setup our test fixture
    SessionRegistry registry = new SessionRegistryImpl();
    registry.registerNewSession(session.getId(), "principal");
    SimpleRedirectSessionInformationExpiredStrategy expiredSessionStrategy = new SimpleRedirectSessionInformationExpiredStrategy(
            "/expired.jsp");
    ConcurrentSessionFilter filter = new ConcurrentSessionFilter(registry, expiredSessionStrategy);
    Instant lastRequest = registry.getSessionInformation(session.getId()).getLastRequest();
    Thread.sleep(1000);
    filter.doFilter(new MockServerHttpExchange(request, response), fc);
    verify(fc).doFilter(new MockServerHttpExchange(request, response));
    assertThat(registry.getSessionInformation(session.getId()).getLastRequest().isAfter(lastRequest)).isTrue();
  }

  @Test
  public void doFilterWhenNoSessionThenChainIsContinued() throws Exception {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    RedirectStrategy redirect = mock(RedirectStrategy.class);
    String expiredUrl = "/expired";
    ConcurrentSessionFilter filter = new ConcurrentSessionFilter(mockSessionRegistry(), expiredUrl);
    filter.setRedirectStrategy(redirect);
    MockFilterChain chain = new MockFilterChain();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(chain.getRequest()).isNotNull();
  }

  @Test
  public void doFilterWhenNoSessionInformationThenChainIsContinued() throws Exception {
    MockRequest request = new MockRequest();
    request.setSession(new MockSession());
    MockResponse response = new MockResponse();
    RedirectStrategy redirect = mock(RedirectStrategy.class);
    SessionRegistry registry = mock(SessionRegistry.class);
    String expiredUrl = "/expired";
    ConcurrentSessionFilter filter = new ConcurrentSessionFilter(registry, expiredUrl);
    filter.setRedirectStrategy(redirect);
    MockFilterChain chain = new MockFilterChain();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(chain.getRequest()).isNotNull();
  }

  @Test
  public void doFilterWhenCustomRedirectStrategyThenCustomRedirectStrategyUsed() throws Exception {
    MockRequest request = new MockRequest();
    MockSession session = new MockSession();
    request.setSession(session);
    MockResponse response = new MockResponse();
    RedirectStrategy redirect = mock(RedirectStrategy.class);
    String expiredUrl = "/expired";
    ConcurrentSessionFilter filter = new ConcurrentSessionFilter(mockSessionRegistry(), expiredUrl);
    filter.setRedirectStrategy(redirect);
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    verify(redirect).sendRedirect(new MockServerHttpExchange(request, response), expiredUrl);
  }

  @Test
  public void doFilterWhenOverrideThenCustomRedirectStrategyUsed() throws Exception {
    MockRequest request = new MockRequest();
    MockSession session = new MockSession();
    request.setSession(session);
    MockResponse response = new MockResponse();
    RedirectStrategy redirect = mock(RedirectStrategy.class);
    final String expiredUrl = "/expired";
    ConcurrentSessionFilter filter = new ConcurrentSessionFilter(mockSessionRegistry(),
            expiredUrl + "will-be-overrridden") {
      @Override
      protected String determineExpiredUrl(ServerHttpExchange request, SessionInformation info) {
        return expiredUrl;
      }
    };
    filter.setRedirectStrategy(redirect);
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    verify(redirect).sendRedirect(new MockServerHttpExchange(request, response), expiredUrl);
  }

  @Test
  public void doFilterWhenNoExpiredUrlThenResponseWritten() throws Exception {
    MockRequest request = new MockRequest();
    MockSession session = new MockSession();
    request.setSession(session);
    MockResponse response = new MockResponse();
    ConcurrentSessionFilter filter = new ConcurrentSessionFilter(mockSessionRegistry());
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, new MockFilterChain());
    assertThat(response.getContentAsString()).contains(
            "This session has been expired (possibly due to multiple concurrent logins being attempted as the same user).");
  }

  @Test
  public void doFilterWhenCustomLogoutHandlersThenHandlersUsed() throws Exception {
    LogoutHandler handler = mock(LogoutHandler.class);
    MockRequest request = new MockRequest();
    MockSession session = new MockSession();
    request.setSession(session);
    MockResponse response = new MockResponse();
    ConcurrentSessionFilter filter = new ConcurrentSessionFilter(mockSessionRegistry());
    filter.setLogoutHandlers(new LogoutHandler[] { handler });
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, new MockFilterChain());
    verify(handler).logout(eq(context), any());
  }

  @Test
  public void doFilterWhenCustomSecurityContextHolderStrategyThenHandlersUsed() throws Exception {
    MockRequest request = new MockRequest();
    MockSession session = new MockSession();
    request.setSession(session);
    MockResponse response = new MockResponse();
    ConcurrentSessionFilter filter = new ConcurrentSessionFilter(mockSessionRegistry());
    SecurityContextHolderStrategy securityContextHolderStrategy = spy(
            new MockSecurityContextHolderStrategy(new TestingAuthenticationToken("user", "password")));
    filter.setSecurityContextHolderStrategy(securityContextHolderStrategy);
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    verify(securityContextHolderStrategy).getContext();
  }

  @Test
  public void setLogoutHandlersWhenNullThenThrowsException() {
    ConcurrentSessionFilter filter = new ConcurrentSessionFilter(new SessionRegistryImpl());
    assertThatIllegalArgumentException().isThrownBy(() -> filter.setLogoutHandlers((List<LogoutHandler>) null));
  }

  @Test
  public void setLogoutHandlersWhenEmptyThenThrowsException() {
    ConcurrentSessionFilter filter = new ConcurrentSessionFilter(new SessionRegistryImpl());
    assertThatIllegalArgumentException().isThrownBy(() -> filter.setLogoutHandlers(new LogoutHandler[0]));
  }

  private SessionRegistry mockSessionRegistry() {
    SessionRegistry registry = mock(SessionRegistry.class);
    SessionInformation information = new SessionInformation("user", "sessionId",
            new Date(System.currentTimeMillis() - 1000));
    information.expireNow();
    given(registry.getSessionInformation(anyString())).willReturn(information);
    return registry;
  }

}
