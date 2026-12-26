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

import java.util.Collections;

import infra.beans.factory.BeanCreationException;
import infra.beans.factory.UnsatisfiedDependencyException;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.web.mock.MockSession;
import infra.security.authentication.RememberMeAuthenticationToken;
import infra.security.authentication.dao.DaoAuthenticationProvider;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.SecurityContextChangedListenerConfig;
import infra.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.RememberMeServices;
import infra.security.web.authentication.rememberme.RememberMeAuthenticationFilter;
import infra.security.web.authentication.rememberme.TokenBasedRememberMeServices;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.session.Session;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.web.ServerHttpExchange;
import infra.web.mock.api.Cookie;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.cookie;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.hamcrest.Matchers.startsWith;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link RememberMeConfigurer}
 *
 * @author Rob Winch
 * @author Eddú Meléndez
 * @author Eleftheria Stein
 */
@ExtendWith(InfraTestContextExtension.class)
public class RememberMeConfigurerTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void postWhenNoUserDetailsServiceThenException() {
    assertThatExceptionOfType(UnsatisfiedDependencyException.class)
            .isThrownBy(() -> this.spring.register(NullUserDetailsConfig.class).autowire())
            .withMessageContaining("userDetailsService is required");
  }

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnRememberMeAuthenticationFilter() {
    this.spring.register(ObjectPostProcessorConfig.class).autowire();
    verify(this.spring.getContext().getBean(ObjectPostProcessorConfig.class).objectPostProcessor)
            .postProcess(any(RememberMeAuthenticationFilter.class));
  }

  @Test
  public void rememberMeWhenInvokedTwiceThenUsesOriginalUserDetailsService() throws Exception {
    given(DuplicateDoesNotOverrideConfig.userDetailsService.loadUserByUsername(anyString()))
            .willReturn(new User("user", "password", Collections.emptyList()));
    this.spring.register(DuplicateDoesNotOverrideConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = get("/")
				.with(httpBasic("user", "password"))
				.param("remember-me", "true");
		// @formatter:on
    this.mvc.perform(request);
    verify(DuplicateDoesNotOverrideConfig.userDetailsService).loadUserByUsername("user");
  }

  @Test
  public void rememberMeWhenUserDetailsServiceNotConfiguredThenUsesBean() throws Exception {
    this.spring.register(UserDetailsServiceBeanConfig.class).autowire();
    MvcResult mvcResult = this.mvc
            .perform(post("/login").with(csrf())
                    .param("username", "user")
                    .param("password", "password")
                    .param("remember-me", "true"))
            .andReturn();
    Cookie rememberMeCookie = mvcResult.getResponse().getCookie("remember-me");
    // @formatter:off
		MockHttpRequestBuilder request = get("/abc").cookie(rememberMeCookie);
		SecurityMockMvcResultMatchers.AuthenticatedMatcher remembermeAuthentication = authenticated()
				.withAuthentication((auth) -> assertThat(auth).isInstanceOf(RememberMeAuthenticationToken.class));
		// @formatter:on
    this.mvc.perform(request).andExpect(remembermeAuthentication);
  }

  @Test
  public void rememberMeWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
    this.spring.register(UserDetailsServiceBeanConfig.class, SecurityContextChangedListenerConfig.class).autowire();
    MvcResult mvcResult = this.mvc
            .perform(post("/login").with(csrf())
                    .param("username", "user")
                    .param("password", "password")
                    .param("remember-me", "true"))
            .andReturn();
    Cookie rememberMeCookie = mvcResult.getResponse().getCookie("remember-me");
    // @formatter:off
		MockHttpRequestBuilder request = get("/abc").cookie(rememberMeCookie);
		SecurityMockMvcResultMatchers.AuthenticatedMatcher remembermeAuthentication = authenticated()
				.withAuthentication((auth) -> assertThat(auth).isInstanceOf(RememberMeAuthenticationToken.class));
		// @formatter:on
    this.mvc.perform(request).andExpect(remembermeAuthentication);
    verify(this.spring.getContext().getBean(SecurityContextHolderStrategy.class), atLeastOnce()).getContext();
  }

  @Test
  public void loginWhenRememberMeTrueThenRespondsWithRememberMeCookie() throws Exception {
    this.spring.register(RememberMeConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password")
				.param("remember-me", "true");
		// @formatter:on
    this.mvc.perform(request).andExpect(cookie().exists("remember-me"));
  }

  @Test
  public void getWhenRememberMeCookieThenAuthenticationIsRememberMeAuthenticationToken() throws Exception {
    this.spring.register(RememberMeConfig.class).autowire();
    MvcResult mvcResult = this.mvc
            .perform(post("/login").with(csrf())
                    .param("username", "user")
                    .param("password", "password")
                    .param("remember-me", "true"))
            .andReturn();
    Cookie rememberMeCookie = mvcResult.getResponse().getCookie("remember-me");
    // @formatter:off
		MockHttpRequestBuilder request = get("/abc").cookie(rememberMeCookie);
		SecurityMockMvcResultMatchers.AuthenticatedMatcher remembermeAuthentication = authenticated()
				.withAuthentication((auth) -> assertThat(auth).isInstanceOf(RememberMeAuthenticationToken.class));
		// @formatter:on
    this.mvc.perform(request).andExpect(remembermeAuthentication);
  }

  @Test
  public void logoutWhenRememberMeCookieThenAuthenticationIsRememberMeCookieExpired() throws Exception {
    this.spring.register(RememberMeConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password")
				.param("remember-me", "true");
		// @formatter:on
    MvcResult mvcResult = this.mvc.perform(loginRequest).andReturn();
    Cookie rememberMeCookie = mvcResult.getResponse().getCookie("remember-me");
    Session session = mvcResult.getRequest().getSession();
    // @formatter:off
		MockHttpRequestBuilder logoutRequest = post("/logout")
				.with(csrf())
				.cookie(rememberMeCookie)
				.session((MockSession) session);
		this.mvc.perform(logoutRequest)
				.andExpect(redirectedUrl("/login?logout"))
				.andExpect(cookie().maxAge("remember-me", 0));
		// @formatter:on
  }

  @Test
  public void getWhenRememberMeCookieAndLoggedOutThenRedirectsToLogin() throws Exception {
    this.spring.register(RememberMeConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password")
				.param("remember-me", "true");
		// @formatter:on
    MvcResult loginMvcResult = this.mvc.perform(loginRequest).andReturn();
    Cookie rememberMeCookie = loginMvcResult.getResponse().getCookie("remember-me");
    Session session = loginMvcResult.getRequest().getSession();
    // @formatter:off
		MockHttpRequestBuilder logoutRequest = post("/logout")
				.with(csrf())
				.cookie(rememberMeCookie)
				.session((MockSession) session);
		// @formatter:on
    MvcResult logoutMvcResult = this.mvc.perform(logoutRequest).andReturn();
    Cookie expiredRememberMeCookie = logoutMvcResult.getResponse().getCookie("remember-me");
    // @formatter:off
		MockHttpRequestBuilder expiredRequest = get("/abc")
				.with(csrf())
				.cookie(expiredRememberMeCookie);
		// @formatter:on
    this.mvc.perform(expiredRequest).andExpect(redirectedUrl("/login"));
  }

  @Test
  public void loginWhenRememberMeConfiguredInLambdaThenRespondsWithRememberMeCookie() throws Exception {
    this.spring.register(RememberMeInLambdaConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password")
				.param("remember-me", "true");
		// @formatter:on
    this.mvc.perform(request).andExpect(cookie().exists("remember-me"));
  }

  @Test
  public void loginWhenRememberMeTrueAndCookieDomainThenRememberMeCookieHasDomain() throws Exception {
    this.spring.register(RememberMeCookieDomainConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password")
				.param("remember-me", "true");
		this.mvc.perform(request).
				andExpect(cookie().exists("remember-me"))
				.andExpect(cookie().domain("remember-me", "spring.io"));
		// @formatter:on
  }

  @Test
  public void loginWhenRememberMeTrueAndCookieDomainInLambdaThenRememberMeCookieHasDomain() throws Exception {
    this.spring.register(RememberMeCookieDomainInLambdaConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password")
				.param("remember-me", "true");
		this.mvc.perform(loginRequest)
				.andExpect(cookie().exists("remember-me"))
				.andExpect(cookie().domain("remember-me", "spring.io"));
		// @formatter:on
  }

  @Test
  public void configureWhenRememberMeCookieNameAndRememberMeServicesThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.spring.register(RememberMeCookieNameAndRememberMeServicesConfig.class).autowire())
            .withRootCauseInstanceOf(IllegalArgumentException.class)
            .withMessageContaining("Can not set rememberMeCookieName and custom rememberMeServices.");
  }

  @Test
  public void getWhenRememberMeCookieAndNoKeyConfiguredThenKeyFromRememberMeServicesIsUsed() throws Exception {
    this.spring.register(FallbackRememberMeKeyConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.with(csrf())
				.param("username", "user")
				.param("password", "password")
				.param("remember-me", "true");
		// @formatter:on
    MvcResult mvcResult = this.mvc.perform(loginRequest).andReturn();
    Cookie rememberMeCookie = mvcResult.getResponse().getCookie("remember-me");
    MockHttpRequestBuilder requestWithRememberme = get("/abc").cookie(rememberMeCookie);
    // @formatter:off
		SecurityMockMvcResultMatchers.AuthenticatedMatcher remembermeAuthentication = authenticated()
				.withAuthentication((auth) -> assertThat(auth).isInstanceOf(RememberMeAuthenticationToken.class));
		// @formatter:on
    this.mvc.perform(requestWithRememberme).andExpect(remembermeAuthentication);
  }

  // gh-13104
  @Test
  public void getWhenCustomSecurityContextRepositoryThenUses() throws Exception {
    this.spring.register(SecurityContextRepositoryConfig.class).autowire();
    SecurityContextRepository repository = this.spring.getContext().getBean(SecurityContextRepository.class);
    MvcResult mvcResult = this.mvc
            .perform(post("/login").with(csrf())
                    .param("username", "user")
                    .param("password", "password")
                    .param("remember-me", "true"))
            .andReturn();
    Cookie rememberMeCookie = mvcResult.getResponse().getCookie("remember-me");
    reset(repository);
    // @formatter:off
		MockHttpRequestBuilder request = get("/abc").cookie(rememberMeCookie);
		SecurityMockMvcResultMatchers.AuthenticatedMatcher remembermeAuthentication = authenticated()
				.withAuthentication((auth) -> assertThat(auth).isInstanceOf(RememberMeAuthenticationToken.class));
		// @formatter:on
    this.mvc.perform(request).andExpect(remembermeAuthentication);
    verify(repository).saveContext(any(), any());
  }

  @Test
  public void rememberMeExpiresSessionWhenSessionManagementMaximumSessionsExceeds() throws Exception {
    this.spring.register(RememberMeMaximumSessionsConfig.class).autowire();

    MockHttpRequestBuilder loginRequest = post("/login").with(csrf())
            .param("username", "user")
            .param("password", "password")
            .param("remember-me", "true");
    MvcResult mvcResult = this.mvc.perform(loginRequest).andReturn();
    Cookie rememberMeCookie = mvcResult.getResponse().getCookie("remember-me");
    Session session = mvcResult.getRequest().getSession();

    MockHttpRequestBuilder exceedsMaximumSessionsRequest = get("/abc").cookie(rememberMeCookie);
    this.mvc.perform(exceedsMaximumSessionsRequest);

    MockHttpRequestBuilder sessionExpiredRequest = get("/abc").cookie(rememberMeCookie)
            .session((MockSession) session);
    this.mvc.perform(sessionExpiredRequest)
            .andExpect(content().string(startsWith("This session has been expired")));
  }

  @Configuration
  @EnableWebSecurity
  static class NullUserDetailsConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.formLogin(withDefaults())
				.rememberMe(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Autowired
    void configure(AuthenticationManagerBuilder auth) {
      User user = (User) PasswordEncodedUser.user();
      DaoAuthenticationProvider provider = new DaoAuthenticationProvider(
              new InMemoryUserDetailsManager(Collections.singletonList(user)));
      // @formatter:off
			auth
				.authenticationProvider(provider);
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ObjectPostProcessorConfig {

    ObjectPostProcessor<Object> objectPostProcessor = spy(ReflectingObjectPostProcessor.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.rememberMe((me) -> me
					.userDetailsService(new AuthenticationManagerBuilder(this.objectPostProcessor).getDefaultUserDetailsService()));
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager();
    }

    @Bean
    ObjectPostProcessor<Object> objectPostProcessor() {
      return this.objectPostProcessor;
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
  static class DuplicateDoesNotOverrideConfig {

    static UserDetailsService userDetailsService = mock(UserDetailsService.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.httpBasic(withDefaults())
				.rememberMe((me) -> me
					.userDetailsService(userDetailsService))
				.rememberMe(withDefaults());
			return http.build();
			// @formatter:on
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(
              // @formatter:off
					User.withDefaultPasswordEncoder()
							.username("user")
							.password("password")
							.roles("USER")
							.build()
					// @formatter:on
      );
    }

  }

  @Configuration
  @EnableWebSecurity
  static class UserDetailsServiceBeanConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.rememberMe(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService customUserDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RememberMeConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.formLogin(withDefaults())
				.rememberMe(withDefaults());
			return http.build();
			// @formatter:on
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RememberMeInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasRole("USER")
				)
				.formLogin(withDefaults())
				.rememberMe(withDefaults());
			return http.build();
			// @formatter:on
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RememberMeCookieDomainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.formLogin(withDefaults())
				.rememberMe((me) -> me
					.rememberMeCookieDomain("spring.io"));
			return http.build();
			// @formatter:on
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RememberMeCookieDomainInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasRole("USER")
				)
				.formLogin(withDefaults())
				.rememberMe((rememberMe) -> rememberMe
						.rememberMeCookieDomain("spring.io")
				);
			return http.build();
			// @formatter:on
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RememberMeCookieNameAndRememberMeServicesConfig {

    static RememberMeServices REMEMBER_ME = mock(RememberMeServices.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.formLogin(withDefaults())
				.rememberMe((me) -> me
					.rememberMeCookieName("SPRING_COOKIE_DOMAIN")
					.rememberMeCookieDomain("spring.io")
					.rememberMeServices(REMEMBER_ME));
			return http.build();
			// @formatter:on
    }

    @Autowired
    void configureGlobal(AuthenticationManagerBuilder auth) throws Exception {
      // @formatter:off
			auth
				.inMemoryAuthentication()
					.withUser(PasswordEncodedUser.user());
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class FallbackRememberMeKeyConfig extends RememberMeConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.formLogin(withDefaults())
				.rememberMe((me) -> me
					.rememberMeServices(new TokenBasedRememberMeServices("key", userDetailsService())));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RememberMeMaximumSessionsConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.authorizeHttpRequests((authorize) -> authorize
									.anyRequest().hasRole("USER")
					)
					.sessionManagement((sessionManagement) -> sessionManagement
									.maximumSessions(1)
					)
					.formLogin(withDefaults())
					.rememberMe(withDefaults());
			return http.build();
			// @formatter:on
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SecurityContextRepositoryConfig {

    private SecurityContextRepository repository = spy(new SpySecurityContextRepository());

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize.anyRequest().authenticated())
				.securityContext((context) -> context.securityContextRepository(this.repository))
				.formLogin(withDefaults())
				.rememberMe(withDefaults());
			return http.build();
			// @formatter:on
    }

    @Bean
    SecurityContextRepository securityContextRepository() {
      return this.repository;
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

    private static class SpySecurityContextRepository implements SecurityContextRepository {

      SecurityContextRepository delegate = new HttpSessionSecurityContextRepository();

      @Override
      public SecurityContext loadContext(ServerHttpExchange context) {
        return this.delegate.loadContext(context);
      }

      @Override
      public void saveContext(SecurityContext context, ServerHttpExchange http) {
        this.delegate.saveContext(context, http);
      }

      @Override
      public boolean containsContext(ServerHttpExchange context) {
        return this.delegate.containsContext(context);
      }

    }

  }

}
