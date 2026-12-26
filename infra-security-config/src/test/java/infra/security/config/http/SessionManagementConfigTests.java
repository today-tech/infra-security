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

package infra.security.config.http;

import org.apache.http.HttpStatus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.security.Principal;
import java.util.List;

import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationContext;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.session.SessionRegistry;
import infra.security.util.FieldUtils;
import infra.security.web.FilterChainProxy;
import infra.security.web.authentication.RememberMeServices;
import infra.security.web.authentication.UsernamePasswordAuthenticationFilter;
import infra.security.web.authentication.logout.CompositeLogoutHandler;
import infra.security.web.authentication.logout.LogoutFilter;
import infra.security.web.authentication.logout.LogoutHandler;
import infra.security.web.authentication.logout.LogoutSuccessEventPublishingLogoutHandler;
import infra.security.web.authentication.session.SessionAuthenticationException;
import infra.security.web.authentication.session.SessionAuthenticationStrategy;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.session.ConcurrentSessionFilter;
import infra.security.web.session.SessionManagementFilter;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.ResultMatcher;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.web.Filter;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.mock.DefaultMockContext;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;

import static infra.http.HttpStatus.I_AM_A_TEAPOT;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.cookie;
import static infra.test.web.mock.result.MockMvcResultMatchers.header;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests session-related functionality for the &lt;http&gt; namespace element and
 * &lt;session-management&gt;
 *
 * @author Luke Taylor
 * @author Rob Winch
 * @author Josh Cummings
 * @author Onur Kagan Ozcan
 * @author Mazen Aissa
 */
@ExtendWith(InfraTestContextExtension.class)
public class SessionManagementConfigTests {

  private static final String CONFIG_LOCATION_PREFIX = "classpath:infra/security/config/http/SessionManagementConfigTests";

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void requestWhenCreateSessionAlwaysThenAlwaysCreatesSession() throws Exception {
    this.infra.configLocations(xml("CreateSessionAlways")).autowire();
    MockRequest request = get("/").buildRequest(this.mockContext());
    MockResponse response = request(request, this.infra.getContext());
    assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
    assertThat(request.getSession(false)).isNotNull();
  }

  @Test
  public void requestWhenCreateSessionIsSetToNeverThenDoesNotCreateSessionOnLoginChallenge() throws Exception {
    this.infra.configLocations(xml("CreateSessionNever")).autowire();
    MockRequest request = get("/auth").buildRequest(this.mockContext());
    MockResponse response = request(request, this.infra.getContext());
    assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_MOVED_TEMPORARILY);
    assertThat(request.getSession(false)).isNull();
  }

  @Test
  public void requestWhenCreateSessionIsSetToNeverThenDoesNotCreateSessionOnLogin() throws Exception {
    this.infra.configLocations(xml("CreateSessionNever")).autowire();
    MockRequest request = post("/login")
            .param("username", "user")
            .param("password", "password")
            .buildRequest(this.mockContext());
    csrf().customize(request, new MockServerHttpExchange(request));
    MockResponse response = request(request, this.infra.getContext());
    assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_MOVED_TEMPORARILY);
    assertThat(request.getSession(false)).isNull();
  }

  @Test
  public void requestWhenCreateSessionIsSetToNeverThenUsesExistingSession() throws Exception {
    this.infra.configLocations(xml("CreateSessionNever")).autowire();
    MockRequest request = post("/login")
            .param("username", "user")
            .param("password", "password")
            .buildRequest(this.mockContext());

    csrf().customize(request, new MockServerHttpExchange(request));
    MockSession session = new MockSession();
    request.setSession(session);
    MockResponse response = request(request, this.infra.getContext());
    assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_MOVED_TEMPORARILY);
    assertThat(request.getSession(false)).isNotNull();
    assertThat(request.getSession(false)
            .getAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY)).isNotNull();
  }

  @Test
  public void requestWhenCreateSessionIsSetToStatelessThenDoesNotCreateSessionOnLoginChallenge() throws Exception {
    this.infra.configLocations(xml("CreateSessionStateless")).autowire();
    // @formatter:off
		this.mvc.perform(get("/auth"))
				.andExpect(status().isFound())
				.andExpect(session().exists(false));
		// @formatter:on
  }

  @Test
  public void requestWhenCreateSessionIsSetToStatelessThenDoesNotCreateSessionOnLogin() throws Exception {
    this.infra.configLocations(xml("CreateSessionStateless")).autowire();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.param("username", "user")
				.param("password", "password")
				.with(csrf());
		this.mvc.perform(loginRequest)
				.andExpect(status().isFound())
				.andExpect(session().exists(false));
		// @formatter:on
  }

  @Test
  public void requestWhenCreateSessionIsSetToStatelessThenIgnoresExistingSession() throws Exception {
    this.infra.configLocations(xml("CreateSessionStateless")).autowire();
    MockHttpRequestBuilder loginRequest = post("/login")
            .param("username", "user")
            .param("password", "password")
            .session(new MockSession())
            .with(csrf());
    MvcResult result = this.mvc.perform(loginRequest)
            .andExpect(status().isFound())
            .andExpect(session()).andReturn();
    assertThat(result.getRequest()
            .getSession(false)
            .getAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY)).isNull();
  }

  @Test
  public void requestWhenCreateSessionIsSetToIfRequiredThenDoesNotCreateSessionOnPublicInvocation() throws Exception {
    this.infra.configLocations(xml("CreateSessionIfRequired")).autowire();
    MockRequest request = get("/").buildRequest(mvc.getMockContext());
    MockResponse response = request(request, this.infra.getContext());
    assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
    assertThat(request.getSession(false)).isNull();
  }

  @Test
  public void requestWhenCreateSessionIsSetToIfRequiredThenCreatesSessionOnLoginChallenge() throws Exception {
    this.infra.configLocations(xml("CreateSessionIfRequired")).autowire();
    MockRequest request = get("/auth").buildRequest(mvc.getMockContext());
    MockResponse response = request(request, this.infra.getContext());
    assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_MOVED_TEMPORARILY);
    assertThat(request.getSession(false)).isNotNull();
  }

  @Test
  public void requestWhenCreateSessionIsSetToIfRequiredThenCreatesSessionOnLogin() throws Exception {
    this.infra.configLocations(xml("CreateSessionIfRequired")).autowire();
    MockRequest request = post("/login")
            .param("username", "user")
            .param("password", "password")
            .buildRequest(mvc.getMockContext());

    csrf().customize(request, new MockServerHttpExchange(request));
    MockResponse response = request(request, infra.getContext());
    assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_MOVED_TEMPORARILY);
    assertThat(request.getSession(false)).isNotNull();
  }

  /**
   * SEC-1208
   */
  @Test
  public void requestWhenRejectingUserBasedOnMaxSessionsExceededThenDoesNotCreateSession() throws Exception {
    this.infra.configLocations(xml("Sec1208")).autowire();
    // @formatter:off
		this.mvc.perform(get("/auth").with(httpBasic("user", "password")))
				.andExpect(status().isOk())
				.andExpect(session());
		this.mvc.perform(get("/auth").with(httpBasic("user", "password")))
				.andExpect(status().isUnauthorized())
				.andExpect(session().exists(false));
		// @formatter:on
  }

  /**
   * SEC-2137
   */
  @Test
  public void requestWhenSessionFixationProtectionDisabledAndConcurrencyControlEnabledThenSessionNotInvalidated()
          throws Exception {
    this.infra.configLocations(xml("Sec2137")).autowire();
    MockSession session = new MockSession();
    // @formatter:off
		this.mvc.perform(get("/auth").session(session).with(httpBasic("user", "password")))
				.andExpect(status().isOk())
				.andExpect(session().id(session.getId()));
		// @formatter:on
  }

  @Test
  public void autowireWhenExportingSessionRegistryBeanThenAvailableForWiring() {
    this.infra.configLocations(xml("ConcurrencyControlSessionRegistryAlias")).autowire();
    this.sessionRegistryIsValid();
  }

  @Test
  public void requestWhenExpiredUrlIsSetThenInvalidatesSessionAndRedirects() throws Exception {
    this.infra.configLocations(xml("ConcurrencyControlExpiredUrl")).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = get("/auth")
				.session(expiredSession())
				.with(httpBasic("user", "password"));
		this.mvc.perform(request)
				.andExpect(redirectedUrl("/expired"))
				.andExpect(session().exists(false));
		// @formatter:on
  }

  @Test
  public void requestWhenConcurrencyControlAndCustomLogoutHandlersAreSetThenAllAreInvokedWhenSessionExpires()
          throws Exception {
    this.infra.configLocations(xml("ConcurrencyControlLogoutAndRememberMeHandlers")).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = get("/auth")
				.session(expiredSession())
				.with(httpBasic("user", "password"));
		this.mvc.perform(request)
				.andExpect(status().isOk())
				.andExpect(cookie().maxAge("testCookie", 0))
				.andExpect(cookie().exists("rememberMeCookie"))
				.andExpect(session().valid(true));
		// @formatter:on
  }

  @Test
  public void requestWhenConcurrencyControlAndRememberMeAreSetThenInvokedWhenSessionExpires() throws Exception {
    this.infra.configLocations(xml("ConcurrencyControlRememberMeHandler")).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = get("/auth")
				.session(expiredSession())
				.with(httpBasic("user", "password"));
		this.mvc.perform(request)
				.andExpect(status().isOk()).andExpect(cookie().exists("rememberMeCookie"))
				.andExpect(session().exists(false));
		// @formatter:on
  }

  /**
   * SEC-2057
   */
  @Test
  public void autowireWhenConcurrencyControlIsSetThenLogoutHandlersGetAuthenticationObject() throws Exception {
    this.infra.configLocations(xml("ConcurrencyControlCustomLogoutHandler")).autowire();
    MvcResult result = this.mvc.perform(get("/auth").with(httpBasic("user", "password")))
            .andExpect(session())
            .andReturn();
    MockSession session = (MockSession) result.getRequest().getSession(false);
    SessionRegistry sessionRegistry = this.infra.getContext().getBean(SessionRegistry.class);
    sessionRegistry.getSessionInformation(session.getId()).expireNow();
    // @formatter:off
		this.mvc.perform(get("/auth").session(session))
				.andExpect(header().string("X-Username", "user"));
		// @formatter:on
  }

  @Test
  public void requestWhenConcurrencyControlIsSetThenDefaultsToResponseBodyExpirationResponse() throws Exception {
    this.infra.configLocations(xml("ConcurrencyControlSessionRegistryAlias")).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = get("/auth")
				.session(expiredSession())
				.with(httpBasic("user", "password"));
		this.mvc.perform(request)
				.andExpect(content().string("This session has been expired (possibly due to multiple concurrent "
						+ "logins being attempted as the same user)."));
		// @formatter:on
  }

  @Test
  public void requestWhenCustomSessionAuthenticationStrategyThenInvokesOnAuthentication() throws Exception {
    this.infra.configLocations(xml("SessionAuthenticationStrategyRef")).autowire();
    this.mvc.perform(get("/auth").with(httpBasic("user", "password")))
            .andExpect(status().isIAmATeapot());
  }

  @Test
  public void autowireWhenSessionRegistryRefIsSetThenAvailableForWiring() {
    this.infra.configLocations(xml("ConcurrencyControlSessionRegistryRef")).autowire();
    this.sessionRegistryIsValid();
  }

  @Test
  public void requestWhenMaxSessionsIsSetThenErrorsWhenExceeded() throws Exception {
    this.infra.configLocations(xml("ConcurrencyControlMaxSessions")).autowire();
    this.mvc.perform(get("/auth").with(httpBasic("user", "password")))
            .andExpect(status().isOk());
    this.mvc.perform(get("/auth").with(httpBasic("user", "password")))
            .andExpect(status().isOk());
    this.mvc.perform(get("/auth").with(httpBasic("user", "password")))
            .andExpect(redirectedUrl("/max-exceeded"));
  }

  @Test
  public void requestWhenMaxSessionsIsSetWithPlaceHolderThenErrorsWhenExceeded() throws Exception {
    System.setProperty("sessionManagement.maxSessions", "1");
    this.infra.configLocations(xml("ConcurrencyControlMaxSessionsPlaceHolder")).autowire();
    this.mvc.perform(get("/auth").with(httpBasic("user", "password")))
            .andExpect(status().isOk());
    this.mvc.perform(get("/auth").with(httpBasic("user", "password")))
            .andExpect(redirectedUrl("/max-exceeded"));
  }

  @Test
  public void autowireWhenSessionFixationProtectionIsNoneAndCsrfDisabledThenSessionManagementFilterIsNotWired() {
    this.infra.configLocations(xml("NoSessionManagementFilter")).autowire();
    assertThat(this.getFilter(SessionManagementFilter.class)).isNull();
  }

  @Test
  public void requestWhenSessionFixationProtectionIsNoneThenSessionNotInvalidated() throws Exception {
    this.infra.configLocations(xml("SessionFixationProtectionNone")).autowire();
    MockSession session = new MockSession();
    String sessionId = session.getId();
    this.mvc.perform(get("/auth").session(session).with(httpBasic("user", "password")))
            .andExpect(session().id(sessionId));
  }

  @Test
  public void requestWhenSessionFixationProtectionIsMigrateSessionThenSessionIsReplaced() throws Exception {
    this.infra.configLocations(xml("SessionFixationProtectionMigrateSession")).autowire();
    MockSession session = new MockSession();
    String sessionId = session.getId();
    MvcResult result = this.mvc.perform(get("/auth").session(session).with(httpBasic("user", "password")))
            .andExpect(session())
            .andReturn();
    assertThat(result.getRequest().getSession(false).getId()).isNotEqualTo(sessionId);
  }

  @Test
  public void requestWhenSessionFixationProtectionIsNoneAndInvalidSessionUrlIsSetThenStillRedirectsOnInvalidSession()
          throws Exception {
    this.infra.configLocations(xml("SessionFixationProtectionNoneWithInvalidSessionUrl")).autowire();
    MockHttpRequestBuilder authRequest = get("/auth")
            .with((request, context) -> {
              request.setRequestedSessionId("1");
              request.setRequestedSessionIdValid(false);
            });
    this.mvc.perform(authRequest)
            .andExpect(redirectedUrl("/timeoutUrl"));
  }

  private void sessionRegistryIsValid() {
    SessionRegistry sessionRegistry = this.infra.getContext().getBean("sessionRegistry", SessionRegistry.class);
    assertThat(sessionRegistry).isNotNull();
    assertThat(this.getFilter(ConcurrentSessionFilter.class)).returns(sessionRegistry,
            this::extractSessionRegistry);
    assertThat(this.getFilter(UsernamePasswordAuthenticationFilter.class)).returns(sessionRegistry,
            this::extractSessionRegistry);
    // SEC-1143
    assertThat(this.getFilter(SessionManagementFilter.class)).returns(sessionRegistry,
            this::extractSessionRegistry);
  }

  private SessionRegistry extractSessionRegistry(ConcurrentSessionFilter filter) {
    return getFieldValue(filter, "sessionRegistry");
  }

  private SessionRegistry extractSessionRegistry(UsernamePasswordAuthenticationFilter filter) {
    SessionAuthenticationStrategy strategy = getFieldValue(filter, "sessionStrategy");
    List<SessionAuthenticationStrategy> strategies = getFieldValue(strategy, "delegateStrategies");
    return getFieldValue(strategies.get(0), "sessionRegistry");
  }

  private SessionRegistry extractSessionRegistry(SessionManagementFilter filter) {
    SessionAuthenticationStrategy strategy = getFieldValue(filter, "sessionAuthenticationStrategy");
    List<SessionAuthenticationStrategy> strategies = getFieldValue(strategy, "delegateStrategies");
    return getFieldValue(strategies.get(0), "sessionRegistry");
  }

  private <T> T getFieldValue(Object target, String fieldName) {
    try {
      return (T) FieldUtils.getFieldValue(target, fieldName);
    }
    catch (Exception ex) {
      throw new RuntimeException(ex);
    }
  }

  private static SessionResultMatcher session() {
    return new SessionResultMatcher();
  }

  /**
   * SEC-2680
   */
  @Test
  public void checkConcurrencyAndLogoutFilterHasSameSizeAndHasLogoutSuccessEventPublishingLogoutHandler() {
    this.infra.configLocations(xml("ConcurrencyControlLogoutAndRememberMeHandlers")).autowire();
    ConcurrentSessionFilter concurrentSessionFilter = getFilter(ConcurrentSessionFilter.class);
    LogoutFilter logoutFilter = getFilter(LogoutFilter.class);
    LogoutHandler csfLogoutHandler = getFieldValue(concurrentSessionFilter, "handlers");
    LogoutHandler lfLogoutHandler = getFieldValue(logoutFilter, "handler");
    assertThat(csfLogoutHandler).isInstanceOf(CompositeLogoutHandler.class);
    assertThat(lfLogoutHandler).isInstanceOf(CompositeLogoutHandler.class);
    List<LogoutHandler> csfLogoutHandlers = getFieldValue(csfLogoutHandler, "logoutHandlers");
    List<LogoutHandler> lfLogoutHandlers = getFieldValue(lfLogoutHandler, "logoutHandlers");
    assertThat(csfLogoutHandlers).hasSameSizeAs(lfLogoutHandlers);
    assertThat(csfLogoutHandlers).hasAtLeastOneElementOfType(LogoutSuccessEventPublishingLogoutHandler.class);
    assertThat(lfLogoutHandlers).hasAtLeastOneElementOfType(LogoutSuccessEventPublishingLogoutHandler.class);
  }

  private static MockResponse request(MockRequest request, ApplicationContext context) throws Exception {
    MockResponse response = new MockResponse();
    FilterChainProxy proxy = context.getBean(FilterChainProxy.class);
    proxy.doFilter(new MockServerHttpExchange(request), (req) -> {
    });
    return response;
  }

  private MockSession expiredSession() {
    MockSession session = new MockSession();
    SessionRegistry sessionRegistry = this.infra.getContext().getBean(SessionRegistry.class);
    sessionRegistry.registerNewSession(session.getId(), "user");
    sessionRegistry.getSessionInformation(session.getId()).expireNow();
    return session;
  }

  private <T extends Filter> T getFilter(Class<T> filterClass) {
    return (T) getFilters().stream().filter(filterClass::isInstance).findFirst().orElse(null);
  }

  private List<Filter> getFilters() {
    FilterChainProxy proxy = this.infra.getContext().getBean(FilterChainProxy.class);
    return proxy.getFilters("/");
  }

  private DefaultMockContext mockContext() {
    ApplicationContext context = this.infra.getContext();
    return new DefaultMockContext(context);
  }

  private String xml(String configName) {
    return CONFIG_LOCATION_PREFIX + "-" + configName + ".xml";
  }

  static class TeapotSessionAuthenticationStrategy implements SessionAuthenticationStrategy {

    @Override
    public void onAuthentication(Authentication authentication, ServerHttpExchange request) throws SessionAuthenticationException {
      request.setStatus(I_AM_A_TEAPOT);
    }

  }

  static class CustomRememberMeServices implements RememberMeServices, LogoutHandler {

    @Override
    public Authentication autoLogin(ServerHttpExchange request) {
      return null;
    }

    @Override
    public void loginFail(ServerHttpExchange request) {
    }

    @Override
    public void loginSuccess(ServerHttpExchange request, Authentication successfulAuthentication) {
    }

    @Override
    public void logout(ServerHttpExchange request, Authentication authentication) {
      request.addHeader("X-Username", authentication.getName());
    }

  }

  @RestController
  static class BasicController {

    @GetMapping("/")
    String ok() {
      return "ok";
    }

    @GetMapping("/auth")
    String auth(Principal principal) {
      return principal.getName();
    }

  }

  private static class SessionResultMatcher implements ResultMatcher {

    private String id;

    private Boolean valid;

    private Boolean exists = true;

    ResultMatcher exists(boolean exists) {
      this.exists = exists;
      return this;
    }

    ResultMatcher valid(boolean valid) {
      this.valid = valid;
      return this.exists(true);
    }

    ResultMatcher id(String id) {
      this.id = id;
      return this.exists(true);
    }

    @Override
    public void match(MvcResult result) {
      if (!this.exists) {
        assertThat(result.getRequest().getSession(false)).isNull();
        return;
      }
      assertThat(result.getRequest().getSession(false)).isNotNull();
      MockSession session = (MockSession) result.getRequest().getSession(false);
      if (this.valid != null) {
        if (this.valid) {
          assertThat(session.isInvalid()).isFalse();
        }
        else {
          assertThat(session.isInvalid()).isTrue();
        }
      }
      if (this.id != null) {
        assertThat(session.getId()).isEqualTo(this.id);
      }
    }

  }

}
