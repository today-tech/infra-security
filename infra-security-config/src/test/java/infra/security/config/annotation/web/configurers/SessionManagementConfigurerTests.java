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

package infra.security.config.annotation.web.configurers;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Answers;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.AuthenticationTrustResolver;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.TestDeferredSecurityContext;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.http.SessionCreationPolicy;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.context.SecurityContext;
import infra.security.core.session.SessionRegistry;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.DefaultSecurityFilterChain;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.session.ChangeSessionIdAuthenticationStrategy;
import infra.security.web.authentication.session.CompositeSessionAuthenticationStrategy;
import infra.security.web.authentication.session.ConcurrentSessionControlAuthenticationStrategy;
import infra.security.web.authentication.session.RegisterSessionAuthenticationStrategy;
import infra.security.web.authentication.session.SessionLimit;
import infra.security.web.context.RequestAttributeSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.savedrequest.RequestCache;
import infra.security.web.session.ConcurrentSessionFilter;
import infra.security.web.session.HttpSessionDestroyedEvent;
import infra.security.web.session.SessionManagementFilter;
import infra.session.Session;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.web.ServerHttpExchange;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.RestController;
import infra.web.mock.MockSession;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.withSettings;

/**
 * Tests for {@link SessionManagementConfigurer}
 *
 * @author Rob Winch
 * @author Eleftheria Stein
 */
@ExtendWith(InfraTestContextExtension.class)
public class SessionManagementConfigurerTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void sessionManagementWhenConfiguredThenDoesNotOverrideRequestCache() throws Exception {
    SessionManagementRequestCacheConfig.REQUEST_CACHE = mock(RequestCache.class);
    this.spring.register(SessionManagementRequestCacheConfig.class).autowire();
    this.mvc.perform(get("/"));
    verify(SessionManagementRequestCacheConfig.REQUEST_CACHE).getMatchingRequest(any(ServerHttpExchange.class));
  }

  @Test
  public void sessionManagementWhenConfiguredThenDoesNotOverrideSecurityContextRepository() throws Exception {
    SessionManagementSecurityContextRepositoryConfig.SECURITY_CONTEXT_REPO = mock(SecurityContextRepository.class);
    given(SessionManagementSecurityContextRepositoryConfig.SECURITY_CONTEXT_REPO
            .loadDeferredContext(any(ServerHttpExchange.class)))
            .willReturn(new TestDeferredSecurityContext(mock(SecurityContext.class), false));
    this.spring.register(SessionManagementSecurityContextRepositoryConfig.class).autowire();
    this.mvc.perform(get("/"));
  }

  @Test
  public void sessionManagementWhenSecurityContextRepositoryIsConfiguredThenUseIt() throws Exception {
    SessionManagementSecurityContextRepositoryConfig.SECURITY_CONTEXT_REPO = mock(SecurityContextRepository.class);
    given(SessionManagementSecurityContextRepositoryConfig.SECURITY_CONTEXT_REPO
            .loadDeferredContext(any(ServerHttpExchange.class)))
            .willReturn(new TestDeferredSecurityContext(mock(SecurityContext.class), false));
    this.spring.register(SessionManagementSecurityContextRepositoryConfig.class).autowire();
    this.mvc.perform(get("/"));
    verify(SessionManagementSecurityContextRepositoryConfig.SECURITY_CONTEXT_REPO)
            .containsContext(any(ServerHttpExchange.class));
  }

  @Test
  public void sessionManagementWhenInvokedTwiceThenUsesOriginalSessionCreationPolicy() throws Exception {
    this.spring.register(InvokeTwiceDoesNotOverride.class).autowire();
    MvcResult mvcResult = this.mvc.perform(get("/")).andReturn();
    Session session = mvcResult.getRequest().getSession(false);
    assertThat(session).isNull();
  }

  // SEC-2137
  @Test
  public void getWhenSessionFixationDisabledAndConcurrencyControlEnabledThenSessionIsNotInvalidated()
          throws Exception {
    this.spring.register(DisableSessionFixationEnableConcurrencyControlConfig.class).autowire();
    MockSession session = new MockSession();
    String sessionId = session.getId();
    // @formatter:off
		MockHttpRequestBuilder request = get("/")
				.with(httpBasic("user", "password"))
				.session(session);
		MvcResult mvcResult = this.mvc.perform(request)
				.andExpect(status().isNotFound())
				.andReturn();
		// @formatter:on
    assertThat(mvcResult.getRequest().getSession().getId()).isEqualTo(sessionId);
  }

  @Test
  public void authenticateWhenNewSessionFixationProtectionInLambdaThenCreatesNewSession() throws Exception {
    this.spring.register(SFPNewSessionInLambdaConfig.class).autowire();
    MockSession givenSession = new MockSession();
    String givenSessionId = givenSession.getId();
    givenSession.setAttribute("name", "value");
    // @formatter:off
		MockHttpRequestBuilder request = get("/auth")
				.session(givenSession)
				.with(httpBasic("user", "password"));
		MockSession resultingSession = (MockSession) this.mvc.perform(request)
				.andExpect(status().isNotFound())
				.andReturn()
				.getRequest()
				.getSession(false);
		// @formatter:on
    assertThat(givenSessionId).isNotEqualTo(resultingSession.getId());
    assertThat(resultingSession.getAttribute("name")).isNull();
  }

  @Test
  public void loginWhenUserLoggedInAndMaxSessionsIsOneThenLoginPrevented() throws Exception {
    this.spring.register(ConcurrencyControlConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder firstRequest = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password");
		this.mvc.perform(firstRequest);
		MockHttpRequestBuilder secondRequest = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password");
		this.mvc.perform(secondRequest)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?error"));
		// @formatter:on
  }

  @Test
  public void loginWhenUserSessionExpiredAndMaxSessionsIsOneThenLoggedIn() throws Exception {
    this.spring.register(ConcurrencyControlConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder firstRequest = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password");
		MvcResult mvcResult = this.mvc.perform(firstRequest)
				.andReturn();
		// @formatter:on
    Session authenticatedSession = mvcResult.getRequest().getSession();
    this.spring.getContext().publishEvent(new HttpSessionDestroyedEvent(authenticatedSession));
    // @formatter:off
		MockHttpRequestBuilder secondRequest = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password");
		this.mvc.perform(secondRequest)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/"));
		// @formatter:on
  }

  @Test
  public void loginWhenUserLoggedInAndMaxSessionsOneInLambdaThenLoginPrevented() throws Exception {
    this.spring.register(ConcurrencyControlInLambdaConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder firstRequest = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password");
		// @formatter:on
    this.mvc.perform(firstRequest);
    // @formatter:off
		MockHttpRequestBuilder secondRequest = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password");
		this.mvc.perform(secondRequest)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?error"));
		// @formatter:on
  }

  @Test
  public void loginWhenAdminUserLoggedInAndSessionLimitIsConfiguredThenLoginSuccessfully() throws Exception {
    this.spring.register(ConcurrencyControlWithSessionLimitConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestBuilder = post("/login")
				.with(csrf())
				.param("username", "admin")
				.param("password", "password");
		Session firstSession = this.mvc.perform(requestBuilder)
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/"))
				.andReturn()
				.getRequest()
				.getSession(false);
		assertThat(firstSession).isNotNull();
		Session secondSession = this.mvc.perform(requestBuilder)
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/"))
				.andReturn()
				.getRequest()
				.getSession(false);
		assertThat(secondSession).isNotNull();
		// @formatter:on
    assertThat(firstSession.getId()).isNotEqualTo(secondSession.getId());
  }

  @Test
  public void loginWhenAdminUserLoggedInAndSessionLimitIsConfiguredThenLoginPrevented() throws Exception {
    this.spring.register(ConcurrencyControlWithSessionLimitConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestBuilder = post("/login")
				.with(csrf())
				.param("username", "admin")
				.param("password", "password");
		Session firstSession = this.mvc.perform(requestBuilder)
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/"))
				.andReturn()
				.getRequest()
				.getSession(false);
		assertThat(firstSession).isNotNull();
		Session secondSession = this.mvc.perform(requestBuilder)
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/"))
				.andReturn()
				.getRequest()
				.getSession(false);
		assertThat(secondSession).isNotNull();
		assertThat(firstSession.getId()).isNotEqualTo(secondSession.getId());
		this.mvc.perform(requestBuilder)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?error"));
		// @formatter:on
  }

  @Test
  public void loginWhenUserLoggedInAndSessionLimitIsConfiguredThenLoginPrevented() throws Exception {
    this.spring.register(ConcurrencyControlWithSessionLimitConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestBuilder = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password");
		Session firstSession = this.mvc.perform(requestBuilder)
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/"))
				.andReturn()
				.getRequest()
				.getSession(false);
		assertThat(firstSession).isNotNull();
		this.mvc.perform(requestBuilder)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?error"));
		// @formatter:on
  }

  @Test
  public void requestWhenSessionCreationPolicyStateLessInLambdaThenNoSessionCreated() throws Exception {
    this.spring.register(SessionCreationPolicyStateLessInLambdaConfig.class).autowire();
    MvcResult mvcResult = this.mvc.perform(get("/")).andReturn();
    Session session = mvcResult.getRequest().getSession(false);
    assertThat(session).isNull();
  }

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnSessionManagementFilter() {
    ObjectPostProcessorConfig.objectPostProcessor = spy(ReflectingObjectPostProcessor.class);
    this.spring.register(ObjectPostProcessorConfig.class).autowire();
    verify(ObjectPostProcessorConfig.objectPostProcessor).postProcess(any(SessionManagementFilter.class));
  }

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnConcurrentSessionFilter() {
    ObjectPostProcessorConfig.objectPostProcessor = spy(ReflectingObjectPostProcessor.class);
    this.spring.register(ObjectPostProcessorConfig.class).autowire();
    verify(ObjectPostProcessorConfig.objectPostProcessor).postProcess(any(ConcurrentSessionFilter.class));
  }

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnConcurrentSessionControlAuthenticationStrategy() {
    ObjectPostProcessorConfig.objectPostProcessor = spy(ReflectingObjectPostProcessor.class);
    this.spring.register(ObjectPostProcessorConfig.class).autowire();
    verify(ObjectPostProcessorConfig.objectPostProcessor)
            .postProcess(any(ConcurrentSessionControlAuthenticationStrategy.class));
  }

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnCompositeSessionAuthenticationStrategy() {
    ObjectPostProcessorConfig.objectPostProcessor = spy(ReflectingObjectPostProcessor.class);
    this.spring.register(ObjectPostProcessorConfig.class).autowire();
    verify(ObjectPostProcessorConfig.objectPostProcessor)
            .postProcess(any(CompositeSessionAuthenticationStrategy.class));
  }

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnRegisterSessionAuthenticationStrategy() {
    ObjectPostProcessorConfig.objectPostProcessor = spy(ReflectingObjectPostProcessor.class);
    this.spring.register(ObjectPostProcessorConfig.class).autowire();
    verify(ObjectPostProcessorConfig.objectPostProcessor)
            .postProcess(any(RegisterSessionAuthenticationStrategy.class));
  }

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnChangeSessionIdAuthenticationStrategy() {
    ObjectPostProcessorConfig.objectPostProcessor = spy(ReflectingObjectPostProcessor.class);
    this.spring.register(ObjectPostProcessorConfig.class).autowire();
    verify(ObjectPostProcessorConfig.objectPostProcessor)
            .postProcess(any(ChangeSessionIdAuthenticationStrategy.class));
  }

  @Test
  public void getWhenAnonymousRequestAndTrustResolverSharedObjectReturnsAnonymousFalseThenSessionIsSaved()
          throws Exception {
    SharedTrustResolverConfig.TR = mock(AuthenticationTrustResolver.class,
            withSettings().defaultAnswer(Answers.CALLS_REAL_METHODS));
    given(SharedTrustResolverConfig.TR.isAnonymous(any())).willReturn(false);
    this.spring.register(SharedTrustResolverConfig.class).autowire();
    MvcResult mvcResult = this.mvc.perform(get("/")).andReturn();
    assertThat(mvcResult.getRequest().getSession(false)).isNotNull();
  }

  @Test
  public void whenOneSessionRegistryBeanThenUseIt() throws Exception {
    SessionRegistryOneBeanConfig.SESSION_REGISTRY = mock(SessionRegistry.class);
    this.spring.register(SessionRegistryOneBeanConfig.class).autowire();
    MockSession session = new MockSession();
    this.mvc.perform(get("/").session(session));
    verify(SessionRegistryOneBeanConfig.SESSION_REGISTRY).getSessionInformation(session.getId());
  }

  @Test
  public void whenTwoSessionRegistryBeansThenUseNeither() throws Exception {
    SessionRegistryTwoBeansConfig.SESSION_REGISTRY_ONE = mock(SessionRegistry.class);
    SessionRegistryTwoBeansConfig.SESSION_REGISTRY_TWO = mock(SessionRegistry.class);
    this.spring.register(SessionRegistryTwoBeansConfig.class).autowire();
    MockSession session = new MockSession();
    this.mvc.perform(get("/").session(session));
    verifyNoInteractions(SessionRegistryTwoBeansConfig.SESSION_REGISTRY_ONE);
    verifyNoInteractions(SessionRegistryTwoBeansConfig.SESSION_REGISTRY_TWO);
  }

  @Test
  public void loginWhenSessionCreationPolicyStatelessThenSecurityContextIsAvailableInRequestAttributes()
          throws Exception {
    this.spring.register(HttpBasicSessionCreationPolicyStatelessConfig.class).autowire();
    // @formatter:off
		MvcResult mvcResult = this.mvc.perform(get("/").with(httpBasic("user", "password")))
				.andExpect(status().isOk())
				.andReturn();
		// @formatter:on
    Session session = mvcResult.getRequest().getSession(false);
    assertThat(session).isNull();
    SecurityContext securityContext = (SecurityContext) mvcResult.getRequest()
            .getAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME);
    assertThat(securityContext).isNotNull();
  }

  @Configuration
  @EnableWebSecurity
  static class SessionManagementRequestCacheConfig {

    static RequestCache REQUEST_CACHE;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.requestCache((cache) -> cache
					.requestCache(REQUEST_CACHE))
				.sessionManagement((management) -> management
					.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SessionManagementSecurityContextRepositoryConfig {

    static SecurityContextRepository SECURITY_CONTEXT_REPO;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityContext((context) -> context
					.securityContextRepository(SECURITY_CONTEXT_REPO))
				.sessionManagement((management) -> management
					.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class InvokeTwiceDoesNotOverride {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((management) -> management
					.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.sessionManagement(withDefaults());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class DisableSessionFixationEnableConcurrencyControlConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.httpBasic(withDefaults())
				.sessionManagement((management) -> management
					.sessionFixation().none()
					.maximumSessions(1));
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SFPNewSessionInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((sessionManagement) -> sessionManagement
						.requireExplicitAuthenticationStrategy(false)
						.sessionFixation(SessionManagementConfigurer.SessionFixationConfigurer::newSession)
				)
				.httpBasic(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ConcurrencyControlConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.sessionManagement((management) -> management
					.maximumSessions(1)
					.maxSessionsPreventsLogin(true));
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ConcurrencyControlInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.sessionManagement((sessionManagement) -> sessionManagement
						.sessionConcurrency((sessionConcurrency) -> sessionConcurrency
								.maximumSessions(1)
								.maxSessionsPreventsLogin(true)
						)
				);
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ConcurrencyControlWithSessionLimitConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, SessionLimit sessionLimit) throws Exception {
      // @formatter:off
			http
					.formLogin(withDefaults())
					.sessionManagement((sessionManagement) -> sessionManagement
									.sessionConcurrency((sessionConcurrency) -> sessionConcurrency
													.maximumSessions(sessionLimit)
													.maxSessionsPreventsLogin(true)
									)
					);
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.admin(), PasswordEncodedUser.user());
    }

    @Bean
    SessionLimit SessionLimit() {
      return (authentication) -> {
        if ("admin".equals(authentication.getName())) {
          return 2;
        }
        return 1;
      };
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SessionCreationPolicyStateLessInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((sessionManagement) -> sessionManagement
						.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
				);
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ObjectPostProcessorConfig {

    static ObjectPostProcessor<Object> objectPostProcessor;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((management) -> management
					.maximumSessions(1));
			return http.build();
			// @formatter:on
    }

    @Bean
    static ObjectPostProcessor<Object> objectPostProcessor() {
      return objectPostProcessor;
    }

  }

  static class ReflectingObjectPostProcessor implements ObjectPostProcessor<Object> {

    @Override
    public <O> O postProcess(O object) {
      return object;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SharedTrustResolverConfig {

    static AuthenticationTrustResolver TR;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((sessions) -> sessions
					.requireExplicitAuthenticationStrategy(false)
				)
				.setSharedObject(AuthenticationTrustResolver.class, TR);
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SessionRegistryOneBeanConfig {

    private static SessionRegistry SESSION_REGISTRY;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((management) -> management
					.maximumSessions(1));
			return http.build();
			// @formatter:on
    }

    @Bean
    SessionRegistry sessionRegistry() {
      return SESSION_REGISTRY;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SessionRegistryTwoBeansConfig {

    private static SessionRegistry SESSION_REGISTRY_ONE;

    private static SessionRegistry SESSION_REGISTRY_TWO;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((management) -> management
					.maximumSessions(1));
			return http.build();
			// @formatter:on
    }

    @Bean
    SessionRegistry sessionRegistryOne() {
      return SESSION_REGISTRY_ONE;
    }

    @Bean
    SessionRegistry sessionRegistryTwo() {
      return SESSION_REGISTRY_TWO;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class DefaultUrlRewriteConfig {

    @Bean
    DefaultSecurityFilterChain configure(HttpSecurity http) throws Exception {
      return http.build();
    }

    @Bean
    EncodesUrls encodesUrls() {
      return new EncodesUrls();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class HttpBasicSessionCreationPolicyStatelessConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((sessionManagement) -> sessionManagement
						.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
				)
				.httpBasic(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

    @Bean
    EncodesUrls encodesUrls() {
      return new EncodesUrls();
    }

  }

  @RestController
  static class EncodesUrls {

    @RequestMapping("/")
    String encoded() {
      return "encoded";
    }

  }

}
