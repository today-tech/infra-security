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

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.core.annotation.Order;
import infra.security.authentication.RememberMeAuthenticationToken;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.RememberMeServices;
import infra.security.web.authentication.rememberme.AbstractRememberMeServices;
import infra.security.web.authentication.rememberme.PersistentRememberMeToken;
import infra.security.web.authentication.rememberme.PersistentTokenRepository;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.test.web.mock.request.MockRequestCustomizer;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.mock.MockSession;
import infra.web.mock.api.Cookie;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Tests to verify that all the functionality of &lt;anonymous&gt; attributes is present
 *
 * @author Rob Winch
 * @author Josh Cummings
 *
 */
@ExtendWith(InfraTestContextExtension.class)
public class NamespaceRememberMeTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void rememberMeLoginWhenUsingDefaultsThenMatchesNamespace() throws Exception {
    this.spring.register(RememberMeConfig.class, SecurityController.class).autowire();
    MvcResult result = this.mvc.perform(post("/login").with(rememberMeLogin())).andReturn();
    MockSession session = (MockSession) result.getRequest().getSession();
    Cookie rememberMe = result.getResponse().getCookie("remember-me");
    assertThat(rememberMe).isNotNull();
    this.mvc.perform(get("/authentication-class").cookie(rememberMe))
            .andExpect(content().string(RememberMeAuthenticationToken.class.getName()));
    // @formatter:off
		MockHttpRequestBuilder logoutRequest = post("/logout")
				.with(csrf())
				.session(session)
				.cookie(rememberMe);
		result = this.mvc.perform(logoutRequest)
				.andExpect(redirectedUrl("/login?logout"))
				.andReturn();
		// @formatter:on
    rememberMe = result.getResponse().getCookie("remember-me");
    assertThat(rememberMe).isNotNull().extracting(Cookie::getMaxAge).isEqualTo(0);
    // @formatter:off
		MockHttpRequestBuilder authenticationClassRequest = post("/authentication-class")
				.with(csrf())
				.cookie(rememberMe);
		this.mvc.perform(authenticationClassRequest)
				.andExpect(redirectedUrl("/login"))
				.andReturn();
		// @formatter:on
  }

  // SEC-3170 - RememberMeService implementations should not have to also implement
  // LogoutHandler
  @Test
  public void logoutWhenCustomRememberMeServicesDeclaredThenUses() throws Exception {
    RememberMeServicesRefConfig.REMEMBER_ME_SERVICES = mock(RememberMeServicesWithoutLogoutHandler.class);
    this.spring.register(RememberMeServicesRefConfig.class).autowire();
    this.mvc.perform(get("/"));
    verify(RememberMeServicesRefConfig.REMEMBER_ME_SERVICES).autoLogin(any(ServerHttpExchange.class));
    this.mvc.perform(post("/login").with(csrf()));
    verify(RememberMeServicesRefConfig.REMEMBER_ME_SERVICES).loginFail(any(ServerHttpExchange.class));
  }

  @Test
  public void rememberMeLoginWhenAuthenticationSuccessHandlerDeclaredThenUses() throws Exception {
    AuthSuccessConfig.SUCCESS_HANDLER = mock(AuthenticationSuccessHandler.class);
    this.spring.register(AuthSuccessConfig.class).autowire();
    MvcResult result = this.mvc.perform(post("/login").with(rememberMeLogin())).andReturn();
    verifyNoMoreInteractions(AuthSuccessConfig.SUCCESS_HANDLER);
    Cookie rememberMe = result.getResponse().getCookie("remember-me");
    assertThat(rememberMe).isNotNull();
    this.mvc.perform(get("/somewhere").cookie(rememberMe));
    verify(AuthSuccessConfig.SUCCESS_HANDLER).onAuthenticationSuccess(any(ServerHttpExchange.class), any(Authentication.class));
  }

  @Test
  public void rememberMeLoginWhenKeyDeclaredThenMatchesNamespace() throws Exception {
    this.spring.register(WithoutKeyConfig.class, SecurityController.class).autowire();
    MockHttpRequestBuilder requestWithRememberme = post("/without-key/login").with(rememberMeLogin());
    // @formatter:off
		Cookie withoutKey = this.mvc.perform(requestWithRememberme)
				.andReturn()
				.getResponse()
				.getCookie("remember-me");
		// @formatter:on
    MockHttpRequestBuilder somewhereRequest = get("/somewhere").cookie(withoutKey);
    // @formatter:off
		this.mvc.perform(somewhereRequest)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login"));
		MockHttpRequestBuilder loginWithRememberme = post("/login").with(rememberMeLogin());
		Cookie withKey = this.mvc.perform(loginWithRememberme)
				.andReturn()
				.getResponse()
				.getCookie("remember-me");
		this.mvc.perform(get("/somewhere").cookie(withKey))
				.andExpect(status().isNotFound());
		// @formatter:on
  }

  // http/remember-me@services-alias is not supported use standard aliasing instead
  // (i.e. @Bean("alias"))
  // http/remember-me@data-source-ref is not supported directly. Instead use
  // http/remember-me@token-repository-ref example
  @Test
  public void rememberMeLoginWhenDeclaredTokenRepositoryThenMatchesNamespace() throws Exception {
    TokenRepositoryRefConfig.TOKEN_REPOSITORY = mock(PersistentTokenRepository.class);
    this.spring.register(TokenRepositoryRefConfig.class).autowire();
    this.mvc.perform(post("/login").with(rememberMeLogin()));
    verify(TokenRepositoryRefConfig.TOKEN_REPOSITORY).createNewToken(any(PersistentRememberMeToken.class));
  }

  @Test
  public void rememberMeLoginWhenTokenValidityDeclaredThenMatchesNamespace() throws Exception {
    this.spring.register(TokenValiditySecondsConfig.class).autowire();
    // @formatter:off
		Cookie expiredRememberMe = this.mvc.perform(post("/login").with(rememberMeLogin()))
				.andReturn()
				.getResponse()
				.getCookie("remember-me");
		// @formatter:on
    assertThat(expiredRememberMe).extracting(Cookie::getMaxAge).isEqualTo(314);
  }

  @Test
  public void rememberMeLoginWhenUsingDefaultsThenCookieMaxAgeMatchesNamespace() throws Exception {
    this.spring.register(RememberMeConfig.class).autowire();
    // @formatter:off
		Cookie expiredRememberMe = this.mvc.perform(post("/login").with(rememberMeLogin()))
				.andReturn()
				.getResponse()
				.getCookie("remember-me");
		// @formatter:on
    assertThat(expiredRememberMe).extracting(Cookie::getMaxAge).isEqualTo(AbstractRememberMeServices.TWO_WEEKS_S);
  }

  @Test
  public void rememberMeLoginWhenUsingSecureCookieThenMatchesNamespace() throws Exception {
    this.spring.register(UseSecureCookieConfig.class).autowire();
    // @formatter:off
		Cookie secureCookie = this.mvc.perform(post("/login").with(rememberMeLogin()))
				.andReturn()
				.getResponse()
				.getCookie("remember-me");
		// @formatter:on
    assertThat(secureCookie).extracting(Cookie::getSecure).isEqualTo(true);
  }

  @Test
  public void rememberMeLoginWhenUsingDefaultsThenCookieSecurityMatchesNamespace() throws Exception {
    this.spring.register(RememberMeConfig.class).autowire();
    // @formatter:off
		Cookie secureCookie = this.mvc.perform(post("/login").with(rememberMeLogin()).secure(true))
				.andReturn()
				.getResponse()
				.getCookie("remember-me");
		// @formatter:on
    assertThat(secureCookie).extracting(Cookie::getSecure).isEqualTo(true);
  }

  @Test
  public void rememberMeLoginWhenParameterSpecifiedThenMatchesNamespace() throws Exception {
    this.spring.register(RememberMeParameterConfig.class).autowire();
    MockHttpRequestBuilder loginWithRememberme = post("/login").with(rememberMeLogin("rememberMe", true));
    // @formatter:off
		Cookie rememberMe = this.mvc.perform(loginWithRememberme)
				.andReturn()
				.getResponse()
				.getCookie("remember-me");
		// @formatter:on
    assertThat(rememberMe).isNotNull();
  }

  // SEC-2880
  @Test
  public void rememberMeLoginWhenCookieNameDeclaredThenMatchesNamespace() throws Exception {
    this.spring.register(RememberMeCookieNameConfig.class).autowire();
    // @formatter:off
		Cookie rememberMe = this.mvc.perform(post("/login").with(rememberMeLogin()))
				.andReturn()
				.getResponse()
				.getCookie("rememberMe");
		// @formatter:on
    assertThat(rememberMe).isNotNull();
  }

  @Test
  public void rememberMeLoginWhenGlobalUserDetailsServiceDeclaredThenMatchesNamespace() throws Exception {
    DefaultsUserDetailsServiceWithDaoConfig.USERDETAILS_SERVICE = mock(UserDetailsService.class);
    this.spring.register(DefaultsUserDetailsServiceWithDaoConfig.class).autowire();
    this.mvc.perform(post("/login").with(rememberMeLogin()));
    verify(DefaultsUserDetailsServiceWithDaoConfig.USERDETAILS_SERVICE).loadUserByUsername("user");
  }

  @Test
  public void rememberMeLoginWhenUserDetailsServiceDeclaredThenMatchesNamespace() throws Exception {
    UserServiceRefConfig.USERDETAILS_SERVICE = mock(UserDetailsService.class);
    this.spring.register(UserServiceRefConfig.class).autowire();
    User user = new User("user", "password", AuthorityUtils.createAuthorityList("ROLE_USER"));
    given(UserServiceRefConfig.USERDETAILS_SERVICE.loadUserByUsername("user")).willReturn(user);
    this.mvc.perform(post("/login").with(rememberMeLogin()));
    verify(UserServiceRefConfig.USERDETAILS_SERVICE).loadUserByUsername("user");
  }

  static MockRequestCustomizer rememberMeLogin() {
    return rememberMeLogin("remember-me", true);
  }

  static MockRequestCustomizer rememberMeLogin(String parameterName, boolean parameterValue) {
    return (request, context) -> {
      csrf().customize(request, context);
      request.setParameter("username", "user");
      request.setParameter("password", "password");
      request.setParameter(parameterName, String.valueOf(parameterValue));
    };
  }

  @Configuration
  @EnableWebSecurity
  static class RememberMeConfig extends UsersConfig {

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

  }

  interface RememberMeServicesWithoutLogoutHandler extends RememberMeServices {

  }

  @Configuration
  @EnableWebSecurity
  static class RememberMeServicesRefConfig {

    static RememberMeServices REMEMBER_ME_SERVICES;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.rememberMe((me) -> me
					.rememberMeServices(REMEMBER_ME_SERVICES));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class AuthSuccessConfig extends UsersConfig {

    static AuthenticationSuccessHandler SUCCESS_HANDLER;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.rememberMe((me) -> me
					.authenticationSuccessHandler(SUCCESS_HANDLER));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class WithoutKeyConfig extends UsersConfig {

    @Bean
    @Order(0)
    SecurityFilterChain withoutKeyFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatcher("/without-key/**")
				.authorizeHttpRequests((authorize) -> authorize.anyRequest().authenticated())
				.formLogin((login) -> login
					.loginProcessingUrl("/without-key/login"))
				.rememberMe(withDefaults());
			return http.build();
			// @formatter:on
    }

    @Bean
    @Order(1)
    SecurityFilterChain keyFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.formLogin(withDefaults())
				.rememberMe((me) -> me
					.key("KeyConfig"));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class TokenRepositoryRefConfig extends UsersConfig {

    static PersistentTokenRepository TOKEN_REPOSITORY;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // JdbcTokenRepositoryImpl tokenRepository = new JdbcTokenRepositoryImpl()
      // tokenRepository.setDataSource(dataSource);
      // @formatter:off
			http
				.formLogin(withDefaults())
				.rememberMe((me) -> me
					.tokenRepository(TOKEN_REPOSITORY));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class TokenValiditySecondsConfig extends UsersConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.formLogin(withDefaults())
				.rememberMe((me) -> me
					.tokenValiditySeconds(314));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class UseSecureCookieConfig extends UsersConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.rememberMe((me) -> me
					.useSecureCookie(true));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RememberMeParameterConfig extends UsersConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.rememberMe((me) -> me
					.rememberMeParameter("rememberMe"));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RememberMeCookieNameConfig extends UsersConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.rememberMe((me) -> me
					.rememberMeCookieName("rememberMe"));
			return http.build();
			// @formatter:on
    }

  }

  @EnableWebSecurity
  @Configuration
  static class DefaultsUserDetailsServiceWithDaoConfig {

    static UserDetailsService USERDETAILS_SERVICE;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.rememberMe(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return USERDETAILS_SERVICE;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class UserServiceRefConfig extends UsersConfig {

    static UserDetailsService USERDETAILS_SERVICE;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.rememberMe((me) -> me
					.userDetailsService(USERDETAILS_SERVICE));
			return http.build();
			// @formatter:on
    }

  }

  static class UsersConfig {

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(
              // @formatter:off
					User.withDefaultPasswordEncoder()
							.username("user")
							.password("password")
							.roles("USER")
							.build());
					// @formatter:on
    }

  }

  @RestController
  static class SecurityController {

    @GetMapping("/authentication-class")
    String authenticationClass(Authentication authentication) {
      return authentication.getClass().getName();
    }

  }

}
