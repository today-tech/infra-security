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

package infra.security.config.annotation.web.configuration;

import com.google.common.net.HttpHeaders;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;
import infra.context.event.EventListener;
import infra.core.Ordered;
import infra.core.annotation.Order;
import infra.security.access.AccessDeniedException;
import infra.security.authentication.AuthenticationEventPublisher;
import infra.security.authentication.AuthenticationProvider;
import infra.security.authentication.TestingAuthenticationProvider;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authentication.event.AbstractAuthenticationEvent;
import infra.security.authentication.event.AbstractAuthenticationFailureEvent;
import infra.security.authentication.event.AuthenticationSuccessEvent;
import infra.security.authentication.password.CompromisedPasswordChecker;
import infra.security.authentication.password.CompromisedPasswordDecision;
import infra.security.authentication.password.CompromisedPasswordException;
import infra.security.config.Customizer;
import infra.security.config.annotation.SecurityContextChangedListenerConfig;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import infra.security.config.annotation.web.configurers.AnonymousConfigurer;
import infra.security.config.annotation.web.configurers.AuthorizeHttpRequestsConfigurer;
import infra.security.config.annotation.web.configurers.FormLoginConfigurer;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.provisioning.UserDetailsManager;
import infra.security.test.web.servlet.RequestCacheResultMatcher;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.UsernamePasswordAuthenticationFilter;
import infra.security.web.authentication.ui.DefaultLoginPageGeneratingFilter;
import infra.security.web.authentication.ui.DefaultLogoutPageGeneratingFilter;
import infra.security.web.header.writers.frameoptions.XFrameOptionsHeaderWriter;
import infra.test.util.ReflectionTestUtils;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.util.InfraStrategies;
import infra.web.Filter;
import infra.web.ServerHttpExchange;
import infra.web.accept.ContentNegotiationStrategy;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;
import infra.web.cors.CorsConfiguration;
import infra.web.cors.CorsConfigurationSource;
import infra.web.cors.UrlBasedCorsConfigurationSource;
import infra.web.filter.CorsFilter;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;
import io.micrometer.observation.ObservationRegistry;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.authentication;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.user;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static infra.test.web.mock.request.MockMvcRequestBuilders.asyncDispatch;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.header;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.request;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.willAnswer;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.withSettings;

/**
 * Tests for {@link HttpSecurityConfiguration}.
 *
 * @author Eleftheria Stein
 */
@ExtendWith({ MockitoExtension.class, InfraTestContextExtension.class })
public class HttpSecurityConfigurationTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  private MockMvc mockMvc;

  @Mock
  private MockedStatic<InfraStrategies> mockedStatic;

  @Test
  public void postWhenDefaultFilterChainBeanThenRespondsWithForbidden() throws Exception {
    this.spring.register(DefaultWithFilterChainConfig.class).autowire();

    this.mockMvc.perform(post("/")).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenDefaultFilterChainBeanThenDefaultHeadersInResponse() throws Exception {
    this.spring.register(DefaultWithFilterChainConfig.class).autowire();
    // @formatter:off
		MvcResult mvcResult = this.mockMvc.perform(get("/").secure(true))
				.andExpect(header().string(HttpHeaders.X_CONTENT_TYPE_OPTIONS, "nosniff"))
				.andExpect(header().string(HttpHeaders.X_FRAME_OPTIONS,
						XFrameOptionsHeaderWriter.XFrameOptionsMode.DENY.name()))
				.andExpect(
						header().string(HttpHeaders.STRICT_TRANSPORT_SECURITY, "max-age=31536000 ; includeSubDomains"))
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-cache, no-store, max-age=0, must-revalidate"))
				.andExpect(header().string(HttpHeaders.EXPIRES, "0"))
				.andExpect(header().string(HttpHeaders.PRAGMA, "no-cache"))
				.andExpect(header().string(HttpHeaders.X_XSS_PROTECTION, "0"))
				.andReturn();
		// @formatter:on
    assertThat(mvcResult.getResponse().getHeaderNames()).containsExactlyInAnyOrder(
            HttpHeaders.X_CONTENT_TYPE_OPTIONS, HttpHeaders.X_FRAME_OPTIONS, HttpHeaders.STRICT_TRANSPORT_SECURITY,
            HttpHeaders.CACHE_CONTROL, HttpHeaders.EXPIRES, HttpHeaders.PRAGMA, HttpHeaders.X_XSS_PROTECTION);
  }

  @Test
  public void logoutWhenDefaultFilterChainBeanThenCreatesDefaultLogoutEndpoint() throws Exception {
    this.spring.register(DefaultWithFilterChainConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(post("/logout").with(csrf()))
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  @Test
  public void loadConfigWhenDefaultConfigThenWebAsyncManagerIntegrationFilterAdded() throws Exception {
    this.spring.register(DefaultWithFilterChainConfig.class, NameController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithBob = get("/name").with(user("Bob"));
		MvcResult mvcResult = this.mockMvc.perform(requestWithBob)
				.andExpect(request().asyncStarted())
				.andReturn();
		this.mockMvc.perform(asyncDispatch(mvcResult))
				.andExpect(status().isOk())
				.andExpect(content().string("Bob"));
		// @formatter:on
  }

  @Test
  public void asyncDispatchWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
    this.spring
            .register(DefaultWithFilterChainConfig.class, SecurityContextChangedListenerConfig.class,
                    NameController.class)
            .autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithBob = get("/name").with(user("Bob"));
		MvcResult mvcResult = this.mockMvc.perform(requestWithBob)
				.andExpect(request().asyncStarted())
				.andReturn();
		this.mockMvc.perform(asyncDispatch(mvcResult))
				.andExpect(status().isOk())
				.andExpect(content().string("Bob"));
		// @formatter:on
    verify(this.spring.getContext().getBean(SecurityContextHolderStrategy.class), atLeastOnce()).getContext();
  }

  @Test
  public void getWhenDefaultFilterChainBeanThenAnonymousPermitted() throws Exception {
    this.spring.register(AuthorizeRequestsConfig.class, UserDetailsConfig.class, BaseController.class).autowire();
    // @formatter:off
		this.mockMvc.perform(get("/"))
				.andExpect(status().isOk());
		// @formatter:on
  }

  @Test
  public void authenticateWhenDefaultFilterChainBeanThenSessionIdChanges() throws Exception {
    this.spring.register(SecurityEnabledConfig.class, UserDetailsConfig.class).autowire();
    MockSession session = new MockSession();
    String sessionId = session.getId();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.param("username", "user")
				.param("password", "password")
				.session(session)
				.with(csrf());
		// @formatter:on
    MvcResult result = this.mockMvc.perform(loginRequest).andReturn();
    assertThat(result.getRequest().getSession(false).getId()).isNotEqualTo(sessionId);
  }

  @Test
  public void authenticateWhenDefaultFilterChainBeanThenRedirectsToSavedRequest() throws Exception {
    this.spring.register(SecurityEnabledConfig.class, UserDetailsConfig.class).autowire();
		MvcResult mvcResult = this.mockMvc.perform(get("/messages"))
				.andReturn();
		ServerHttpExchange request = mvcResult.getContext();
		MockResponse response = mvcResult.getResponse();
		MockSession session = (MockSession) mvcResult
				.getRequest()
				.getSession();
		MockHttpRequestBuilder loginRequest = post("/login")
				.param("username", "user")
				.param("password", "password")
				.session(session)
				.with(csrf());
		this.mockMvc.perform(loginRequest)
				.andExpect(RequestCacheResultMatcher.redirectToCachedRequest());
  }

  @Test
  public void authenticateWhenDefaultFilterChainBeanThenRolePrefixIsSet() throws Exception {
    this.spring.register(SecurityEnabledConfig.class, UserDetailsConfig.class, UserController.class).autowire();
    TestingAuthenticationToken user = new TestingAuthenticationToken("user", "password", "ROLE_USER");
    // @formatter:off
		this.mockMvc
				.perform(get("/user").with(authentication(user)))
				.andExpect(status().isOk());
		// @formatter:on
  }

  @Test
  public void loginWhenUsingDefaultsThenDefaultLoginPageGenerated() throws Exception {
    this.spring.register(SecurityEnabledConfig.class).autowire();
    this.mockMvc.perform(get("/login")).andExpect(status().isOk());
  }

  @Test
  public void loginWhenUsingDefaultsThenDefaultLoginFailurePageGenerated() throws Exception {
    this.spring.register(SecurityEnabledConfig.class).autowire();
    this.mockMvc.perform(get("/login?error")).andExpect(status().isOk());
  }

  @Test
  public void loginWhenUsingDefaultsThenDefaultLogoutSuccessPageGenerated() throws Exception {
    this.spring.register(SecurityEnabledConfig.class).autowire();
    this.mockMvc.perform(get("/login?logout")).andExpect(status().isOk());
  }

  @Test
  public void loginWhenUsingDefaultThenAuthenticationEventPublished() throws Exception {
    this.spring
            .register(SecurityEnabledConfig.class, UserDetailsConfig.class, AuthenticationEventListenerConfig.class)
            .autowire();
    AuthenticationEventListenerConfig.clearEvents();
    this.mockMvc.perform(formLogin()).andExpect(status().is3xxRedirection());
    assertThat(AuthenticationEventListenerConfig.EVENTS).isNotEmpty();
    assertThat(AuthenticationEventListenerConfig.EVENTS).hasSize(1);
  }

  @Test
  public void loginWhenUsingDefaultAndNoUserDetailsServiceThenAuthenticationEventPublished() throws Exception {
    this.spring
            .register(SecurityEnabledConfig.class, UserDetailsConfig.class, AuthenticationEventListenerConfig.class)
            .autowire();
    AuthenticationEventListenerConfig.clearEvents();
    this.mockMvc.perform(formLogin()).andExpect(status().is3xxRedirection());
    assertThat(AuthenticationEventListenerConfig.EVENTS).isNotEmpty();
    assertThat(AuthenticationEventListenerConfig.EVENTS).hasSize(1);
  }

  @Test
  public void loginWhenUsingCustomAuthenticationEventPublisherThenAuthenticationEventPublished() throws Exception {
    this.spring
            .register(SecurityEnabledConfig.class, UserDetailsConfig.class,
                    CustomAuthenticationEventPublisherConfig.class)
            .autowire();
    CustomAuthenticationEventPublisherConfig.clearEvents();
    this.mockMvc.perform(formLogin()).andExpect(status().is3xxRedirection());
    assertThat(CustomAuthenticationEventPublisherConfig.EVENTS).isNotEmpty();
    assertThat(CustomAuthenticationEventPublisherConfig.EVENTS).hasSize(1);
  }

  @Test
  public void loginWhenUsingCustomAuthenticationEventPublisherAndNoUserDetailsServiceThenAuthenticationEventPublished()
          throws Exception {
    this.spring.register(SecurityEnabledConfig.class, CustomAuthenticationEventPublisherConfig.class).autowire();
    CustomAuthenticationEventPublisherConfig.clearEvents();
    this.mockMvc.perform(formLogin()).andExpect(status().is3xxRedirection());
    assertThat(CustomAuthenticationEventPublisherConfig.EVENTS).isNotEmpty();
    assertThat(CustomAuthenticationEventPublisherConfig.EVENTS).hasSize(1);
  }

  @Test
  public void configureWhenDefaultConfigurerAsSpringFactoryThenDefaultConfigurerApplied() {
    DefaultConfigurer configurer = new DefaultConfigurer();
    this.mockedStatic
            .when(() -> InfraStrategies.find(AbstractHttpConfigurer.class, getClass().getClassLoader()))
            .thenReturn(Arrays.asList(configurer));
    this.spring.register(DefaultWithFilterChainConfig.class).autowire();
    assertThat(configurer.init).isTrue();
    assertThat(configurer.configure).isTrue();
  }

  @Test
  public void getWhenCustomContentNegotiationStrategyThenUses() throws Exception {
    this.spring.register(CustomContentNegotiationStrategyConfig.class).autowire();
    this.mockMvc.perform(get("/"));
    verify(CustomContentNegotiationStrategyConfig.CNS, atLeastOnce())
            .resolveMediaTypes(any(ServerHttpExchange.class));
  }

  // gh-13084
  @Test
  public void configureWhenNoAuthenticationManagerAndObservationRegistryNotNoOpThenConfigure() throws Exception {
    this.spring.register(ObservationConfig.class, NoAuthenticationManagerConfig.class).autowire();
    this.mockMvc.perform(get("/"));
  }

  // gh-13203
  @Test
  public void disableConfigurerWhenAppliedByAnotherConfigurerThenNotApplied() {
    this.spring.register(ApplyCustomDslConfig.class).autowire();
    SecurityFilterChain filterChain = this.spring.getContext().getBean(SecurityFilterChain.class);
    List<Filter> filters = filterChain.getFilters();
    assertThat(filters).doesNotHaveAnyElementsOfTypes(DefaultLoginPageGeneratingFilter.class,
            DefaultLogoutPageGeneratingFilter.class);
  }

  @Test
  public void configureWhenCorsConfigurationSourceThenApplyCors() throws Exception {
    this.spring.register(CorsConfigurationSourceConfig.class, DefaultWithFilterChainConfig.class).autowire();
    SecurityFilterChain filterChain = this.spring.getContext().getBean(SecurityFilterChain.class);
    CorsFilter corsFilter = (CorsFilter) filterChain.getFilters()
            .stream()
            .filter((f) -> f instanceof CorsFilter)
            .findFirst()
            .get();
    Object configSource = ReflectionTestUtils.getField(corsFilter, "configSource");
    assertThat(configSource).isInstanceOf(UrlBasedCorsConfigurationSource.class);
  }

  // gh-15378
  @Test
  public void configureWhenNoUrlBasedCorsConfigThenNoCorsAppliedAndVaryHeaderNotPresent() throws Exception {
    this.spring.register(NonUrlBasedCorsConfig.class, DefaultWithFilterChainConfig.class).autowire();
    SecurityFilterChain filterChain = this.spring.getContext().getBean(SecurityFilterChain.class);
    assertThat(filterChain.getFilters()).noneMatch((filter) -> filter instanceof CorsFilter);

    this.mockMvc.perform(get("/")).andExpect(header().doesNotExist("Vary"));
  }

  @Test
  public void configureWhenAddingCustomDslUsingWithThenApplied() throws Exception {
    this.spring.register(WithCustomDslConfig.class, UserDetailsConfig.class).autowire();
    SecurityFilterChain filterChain = this.spring.getContext().getBean(SecurityFilterChain.class);
    List<Filter> filters = filterChain.getFilters();
    assertThat(filters).hasAtLeastOneElementOfType(UsernamePasswordAuthenticationFilter.class);
    this.mockMvc.perform(formLogin()).andExpectAll(redirectedUrl("/"), authenticated());
  }

  @Test
  public void configureWhenCustomDslAddedFromFactoriesAndDisablingUsingWithThenNotApplied() throws Exception {
    this.mockedStatic
            .when(() -> InfraStrategies.find(AbstractHttpConfigurer.class, getClass().getClassLoader()))
            .thenReturn(List.of(new WithCustomDsl()));
    this.spring.register(WithCustomDslDisabledConfig.class, UserDetailsConfig.class).autowire();
    SecurityFilterChain filterChain = this.spring.getContext().getBean(SecurityFilterChain.class);
    List<Filter> filters = filterChain.getFilters();
    assertThat(filters).doesNotHaveAnyElementsOfTypes(UsernamePasswordAuthenticationFilter.class);
    this.mockMvc.perform(formLogin()).andExpectAll(status().isNotFound(), unauthenticated());
  }

  @Test
  void loginWhenCompromisePasswordCheckerConfiguredAndPasswordCompromisedThenUnauthorized() throws Exception {
    this.spring
            .register(SecurityEnabledConfig.class, UserDetailsConfig.class, CompromisedPasswordCheckerConfig.class)
            .autowire();
    this.mockMvc.perform(formLogin().password("password"))
            .andExpectAll(status().isFound(), redirectedUrl("/login?error"), unauthenticated());
  }

  @Test
  void loginWhenCompromisedPasswordAndRedirectIfPasswordExceptionThenRedirectedToResetPassword() throws Exception {
    this.spring
            .register(SecurityEnabledRedirectIfPasswordExceptionConfig.class, UserDetailsConfig.class,
                    CompromisedPasswordCheckerConfig.class)
            .autowire();
    this.mockMvc.perform(formLogin().password("password"))
            .andExpectAll(status().isFound(), redirectedUrl("/reset-password"), unauthenticated());
  }

  @Test
  void loginWhenCompromisePasswordCheckerConfiguredAndPasswordNotCompromisedThenSuccess() throws Exception {
    this.spring
            .register(SecurityEnabledConfig.class, UserDetailsConfig.class, CompromisedPasswordCheckerConfig.class)
            .autowire();
    UserDetailsManager userDetailsManager = this.spring.getContext().getBean(UserDetailsManager.class);
    UserDetails notCompromisedPwUser = User.withDefaultPasswordEncoder()
            .username("user2")
            .password("password2")
            .roles("USER")
            .build();
    userDetailsManager.createUser(notCompromisedPwUser);
    this.mockMvc.perform(formLogin().user("user2").password("password2"))
            .andExpectAll(status().isFound(), redirectedUrl("/"), authenticated());
  }

  @Test
  void authorizeHttpRequestsCustomizerBean() throws Exception {
    this.spring.register(AuthorizeRequestsBeanConfiguration.class, UserDetailsConfig.class).autowire();

    Customizer<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry> authorizeRequests = this.spring
            .getContext()
            .getBean("authorizeRequests", Customizer.class);

    verify(authorizeRequests).customize(any());

  }

  @Test
  void multiAuthorizeHttpRequestsCustomizerBean() throws Exception {
    this.spring.register(MultiAuthorizeRequestsBeanConfiguration.class, UserDetailsConfig.class).autowire();

    Customizer<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry> authorizeRequests0 = this.spring
            .getContext()
            .getBean("authorizeRequests0", Customizer.class);
    Customizer<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry> authorizeRequests = this.spring
            .getContext()
            .getBean("authorizeRequests", Customizer.class);
    InOrder inOrder = Mockito.inOrder(authorizeRequests0, authorizeRequests);

    ArgumentCaptor<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry> arg0 = ArgumentCaptor
            .forClass(AuthorizeHttpRequestsConfigurer.AuthorizationManagerRequestMatcherRegistry.class);
    ArgumentCaptor<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry> arg1 = ArgumentCaptor
            .forClass(AuthorizeHttpRequestsConfigurer.AuthorizationManagerRequestMatcherRegistry.class);
    inOrder.verify(authorizeRequests0).customize(arg0.capture());
    inOrder.verify(authorizeRequests).customize(arg1.capture());
  }

  @Test
  void disableAuthorizeHttpRequestsCustomizerBean() throws Exception {
    this.spring.register(AuthorizeRequestsBeanConfiguration.class, UserDetailsConfig.class).autowire();

    Customizer<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry> authorizeRequests = this.spring
            .getContext()
            .getBean("authorizeRequests", Customizer.class);

    verify(authorizeRequests).customize(any());

  }

  @Test
  void httpSecurityCustomizerBean() throws Exception {
    this.spring.register(HttpSecurityCustomizerBeanConfiguration.class, UserDetailsConfig.class).autowire();

    Customizer<HttpSecurity> httpSecurityCustomizer = this.spring.getContext()
            .getBean("httpSecurityCustomizer", Customizer.class);

    ArgumentCaptor<HttpSecurity> arg0 = ArgumentCaptor.forClass(HttpSecurity.class);
    verify(httpSecurityCustomizer).customize(arg0.capture());
  }

  @Test
  void multiHttpSecurityCustomizerBean() throws Exception {
    this.spring.register(MultiHttpSecurityCustomizerBeanConfiguration.class, UserDetailsConfig.class).autowire();

    Customizer<HttpSecurity> httpSecurityCustomizer = this.spring.getContext()
            .getBean("httpSecurityCustomizer", Customizer.class);
    Customizer<HttpSecurity> httpSecurityCustomizer0 = this.spring.getContext()
            .getBean("httpSecurityCustomizer0", Customizer.class);
    InOrder inOrder = Mockito.inOrder(httpSecurityCustomizer0, httpSecurityCustomizer);

    ArgumentCaptor<HttpSecurity> arg0 = ArgumentCaptor.forClass(HttpSecurity.class);
    ArgumentCaptor<HttpSecurity> arg1 = ArgumentCaptor.forClass(HttpSecurity.class);
    inOrder.verify(httpSecurityCustomizer0).customize(arg0.capture());
    inOrder.verify(httpSecurityCustomizer).customize(arg1.capture());
  }

  @RestController
  static class NameController {

    @GetMapping("/name")
    Callable<String> name(Authentication authentication) {
      return () -> authentication.getName();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class DefaultWithFilterChainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class AuthorizeRequestsConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().permitAll()
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SecurityEnabledConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
					)
					.formLogin(withDefaults())
					.build();
			// @formatter:on
    }

  }

  @Configuration
  static class UserDetailsConfig {

    @Bean
    InMemoryUserDetailsManager userDetailsService() {
      // @formatter:off
			UserDetails user = User.withDefaultPasswordEncoder()
					.username("user")
					.password("password")
					.roles("USER")
					.build();
			// @formatter:on
      return new InMemoryUserDetailsManager(user);
    }

  }

  @Configuration
  static class CustomAuthenticationEventPublisherConfig {

    static List<Authentication> EVENTS = new ArrayList<>();

    static void clearEvents() {
      EVENTS.clear();
    }

    @Bean
    AuthenticationEventPublisher publisher() {
      return new AuthenticationEventPublisher() {

        @Override
        public void publishAuthenticationSuccess(Authentication authentication) {
          EVENTS.add(authentication);
        }

        @Override
        public void publishAuthenticationFailure(AuthenticationException exception,
                Authentication authentication) {
          EVENTS.add(authentication);
        }
      };
    }

  }

  @Configuration
  static class AuthenticationEventListenerConfig {

    static List<AbstractAuthenticationEvent> EVENTS = new ArrayList<>();

    static void clearEvents() {
      EVENTS.clear();
    }

    @EventListener
    void onAuthenticationSuccessEvent(AuthenticationSuccessEvent event) {
      EVENTS.add(event);
    }

    @EventListener
    void onAuthenticationFailureEvent(AbstractAuthenticationFailureEvent event) {
      EVENTS.add(event);
    }

  }

  @RestController
  static class BaseController {

    @GetMapping("/")
    void index() {
    }

  }

  @RestController
  static class UserController {

    @GetMapping("/user")
    void user(ServerHttpExchange request) {
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CustomContentNegotiationStrategyConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.authorizeHttpRequests((authorize) -> authorize
							.anyRequest().authenticated()
					);
			// @formatter:on
      return http.build();
    }

    static ContentNegotiationStrategy CNS = mock(ContentNegotiationStrategy.class);

    @Bean
    static ContentNegotiationStrategy cns() {
      return CNS;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NoAuthenticationManagerConfig {

    @Bean
    SecurityFilterChain apiSecurity(HttpSecurity http) throws Exception {
      http.anonymous(AnonymousConfigurer::disable);
      return http.build();
    }

    @Bean
    AuthenticationProvider authenticationProvider1() {
      return new TestingAuthenticationProvider();
    }

    @Bean
    AuthenticationProvider authenticationProvider2() {
      return new TestingAuthenticationProvider();
    }

  }

  @Configuration
  static class ObservationConfig {

    @Bean
    ObservationRegistry observationRegistry() {
      return ObservationRegistry.create();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ApplyCustomDslConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.with(CustomDsl.customDsl());
      return http.build();
    }

  }

  static class CustomDsl extends AbstractHttpConfigurer<CustomDsl, HttpSecurity> {

    @Override
    public void init(HttpSecurity http) {
      http.formLogin(FormLoginConfigurer::disable);
    }

    static CustomDsl customDsl() {
      return new CustomDsl();
    }

  }

  @Configuration
  static class CorsConfigurationSourceConfig {

    @Bean
    CorsConfigurationSource corsConfigurationSource() {
      UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
      CorsConfiguration corsConfiguration = new CorsConfiguration();
      corsConfiguration.setAllowedOrigins(List.of("http://localhost:8080"));
      source.registerCorsConfiguration("/**", corsConfiguration);
      return source;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NonUrlBasedCorsConfig {

    @Bean
    CorsConfigurationSource corsConfigurationSource() {
      return new CustomCorsConfigurationSource();
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

  }

  static class CustomCorsConfigurationSource implements CorsConfigurationSource {

    @Override
    public CorsConfiguration getCorsConfiguration(ServerHttpExchange request) {
      CorsConfiguration configuration = new CorsConfiguration();
      configuration.setAllowedOrigins(List.of("http://localhost:8080"));
      return configuration;
    }

  }

  static class DefaultConfigurer extends AbstractHttpConfigurer<DefaultConfigurer, HttpSecurity> {

    boolean init;

    boolean configure;

    @Override
    public void init(HttpSecurity builder) {
      this.init = true;
    }

    @Override
    public void configure(HttpSecurity builder) {
      this.configure = true;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class WithCustomDslConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.with(new WithCustomDsl(), Customizer.withDefaults())
					.httpBasic(Customizer.withDefaults());
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class WithCustomDslDisabledConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.with(new WithCustomDsl(), (dsl) -> dsl.disable())
					.httpBasic(Customizer.withDefaults());
			// @formatter:on
      return http.build();
    }

  }

  static class WithCustomDsl extends AbstractHttpConfigurer<WithCustomDsl, HttpSecurity> {

    @Override
    public void init(HttpSecurity builder) {
      builder.formLogin(Customizer.withDefaults());
    }

  }

  @Configuration(proxyBeanMethods = false)
  static class CompromisedPasswordCheckerConfig {

    @Bean
    TestCompromisedPasswordChecker compromisedPasswordChecker() {
      return new TestCompromisedPasswordChecker();
    }

  }

  @Configuration(proxyBeanMethods = false)
  @EnableWebSecurity
  static class SecurityEnabledRedirectIfPasswordExceptionConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
							.anyRequest().authenticated()
					)
					.formLogin((form) -> form
							.failureHandler((request, exception) -> {
								if (exception instanceof CompromisedPasswordException) {
                  request.sendRedirect("/reset-password");
									return;
								}
                request.sendRedirect("/login?error");
							})
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration(proxyBeanMethods = false)
  @EnableWebSecurity
  @EnableWebMvc
  static class AuthorizeRequestsBeanConfiguration {

    @Bean
    SecurityFilterChain noAuthorizeSecurity(HttpSecurity http) throws Exception {
      http.httpBasic(withDefaults());
      return http.build();
    }

    @Bean
    static Customizer<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry> authorizeRequests()
            throws Exception {
      Customizer<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry> authz = mock(
              Customizer.class, withSettings().name("authz"));
      // prevent validation errors of no authorization rules being defined
      willAnswer(((invocation) -> {
        AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry requests = invocation
                .getArgument(0);
        requests.anyRequest().authenticated();
        return null;
      })).given(authz).customize(any());
      return authz;
    }

    @RestController
    static class PublicController {

      @GetMapping("/public")
      String permitAll() {
        return "public";
      }

    }

  }

  @Configuration(proxyBeanMethods = false)
  @EnableWebSecurity
  @EnableWebMvc
  static class DisableAuthorizeRequestsBeanConfiguration {

    @Bean
    SecurityFilterChain infraSecurity(HttpSecurity http) throws Exception {
      http.httpBasic(withDefaults());
      // @formatter:off
			http.authorizeHttpRequests((requests) -> requests
				.anyRequest().permitAll()
			);
			// @formatter:on
      return http.build();
    }

    @Bean
    static Customizer<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry> authorizeRequests()
            throws Exception {
      // @formatter:off
			return (requests) -> requests
				.anyRequest().denyAll();
			// @formatter:on
    }

    @RestController
    static class PublicController {

      @GetMapping("/public")
      String permitAll() {
        return "public";
      }

    }

  }

  @Configuration(proxyBeanMethods = false)
  @Import(AuthorizeRequestsBeanConfiguration.class)
  static class MultiAuthorizeRequestsBeanConfiguration {

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    static Customizer<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry> authorizeRequests0()
            throws Exception {
      return mock(Customizer.class, withSettings().name("authz0"));
    }

  }

  @Configuration(proxyBeanMethods = false)
  @EnableWebSecurity
  @EnableWebMvc
  static class HttpSecurityCustomizerBeanConfiguration {

    @Bean
    SecurityFilterChain infraSecurity(HttpSecurity http) throws Exception {
      http.httpBasic(withDefaults());
      return http.build();
    }

    @Bean
    static Customizer<HttpSecurity> httpSecurityCustomizer() {
      return mock(Customizer.class, withSettings().name("httpSecurityCustomizer"));
    }

    @RestController
    static class PublicController {

      @GetMapping("/public")
      String permitAll() {
        return "public";
      }

    }

  }

  @Configuration(proxyBeanMethods = false)
  @Import(HttpSecurityCustomizerBeanConfiguration.class)
  static class MultiHttpSecurityCustomizerBeanConfiguration {

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    static Customizer<HttpSecurity> httpSecurityCustomizer0() throws Exception {
      return mock(Customizer.class, withSettings().name("httpSecurityCustomizer0"));
    }

  }

  private static class TestCompromisedPasswordChecker implements CompromisedPasswordChecker {

    @Override
    public CompromisedPasswordDecision check(String password) {
      if ("password".equals(password)) {
        return new CompromisedPasswordDecision(true);
      }
      return new CompromisedPasswordDecision(false);
    }

  }

}
