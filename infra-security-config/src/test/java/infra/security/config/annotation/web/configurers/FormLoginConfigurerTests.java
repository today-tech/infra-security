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
import infra.security.access.prepost.PreAuthorize;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.authorization.AllAuthoritiesAuthorizationManager;
import infra.security.authorization.AuthenticatedAuthorizationManager;
import infra.security.authorization.AuthorityAuthorizationManager;
import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.AuthorizationManagers;
import infra.security.config.Customizer;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.SecurityContextChangedListenerConfig;
import infra.security.config.annotation.method.configuration.EnableMethodSecurity;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.annotation.web.configuration.WebSecurityCustomizer;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.config.users.AuthenticationTestConfiguration;
import infra.security.config.web.PathPatternRequestMatcherBuilderFactoryBean;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.core.context.SecurityContextChangedListener;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.test.web.mock.request.SecurityMockMvcRequestBuilders;
import infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers;
import infra.security.web.PortMapper;
import infra.security.web.SecurityFilterChain;
import infra.security.web.access.ExceptionTranslationFilter;
import infra.security.web.access.intercept.RequestAuthorizationContext;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import infra.security.web.authentication.UsernamePasswordAuthenticationFilter;
import infra.security.web.authentication.ott.OneTimeTokenGenerationSuccessHandler;
import infra.security.web.authentication.ott.RedirectOneTimeTokenGenerationSuccessHandler;
import infra.security.web.savedrequest.RequestCache;
import infra.test.web.mock.MockMvc;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;
import infra.web.mock.MockSession;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.config.annotation.SecurityContextChangedListenerArgumentMatchers.setAuthentication;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestBuilders.formLogin;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestBuilders.logout;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.user;
import static infra.security.test.web.mock.response.SecurityMockMvcResultMatchers.authenticated;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.forwardedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 * @author Eleftheria Stein
 */
@ExtendWith(InfraTestContextExtension.class)
public class FormLoginConfigurerTests {

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired
  private MockMvc mockMvc;

  @Test
  public void requestCache() throws Exception {
    this.infra.register(RequestCacheConfig.class, AuthenticationTestConfiguration.class).autowire();
    RequestCacheConfig config = this.infra.getContext().getBean(RequestCacheConfig.class);
    this.mockMvc.perform(formLogin()).andExpect(authenticated());
    verify(config.requestCache).getRequest(any());
  }

  @Test
  public void requestCacheAsBean() throws Exception {
    this.infra.register(RequestCacheBeanConfig.class, AuthenticationTestConfiguration.class).autowire();
    RequestCache requestCache = this.infra.getContext().getBean(RequestCache.class);
    this.mockMvc.perform(formLogin()).andExpect(authenticated());
    verify(requestCache).getRequest(any());
  }

  @Test
  public void loginWhenFormLoginConfiguredThenHasDefaultUsernameAndPasswordParameterNames() throws Exception {
    this.infra.register(FormLoginConfig.class).autowire();
    // @formatter:off
		SecurityMockMvcRequestBuilders.FormLoginRequestBuilder loginRequest = formLogin()
				.user("username", "user")
				.password("password", "password");
		this.mockMvc.perform(loginRequest)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/"));
		// @formatter:on
  }

  @Test
  public void formLoginWhenSecurityContextHolderStrategyThenUses() throws Exception {
    this.infra.register(FormLoginConfig.class, SecurityContextChangedListenerConfig.class).autowire();
    // @formatter:off
		SecurityMockMvcRequestBuilders.FormLoginRequestBuilder loginRequest = formLogin()
				.user("username", "user")
				.password("password", "password");
		this.mockMvc.perform(loginRequest)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/"));
		// @formatter:on
    SecurityContextHolderStrategy strategy = this.infra.getContext().getBean(SecurityContextHolderStrategy.class);
    verify(strategy, atLeastOnce()).getContext();
    SecurityContextChangedListener listener = this.infra.getContext()
            .getBean(SecurityContextChangedListener.class);
    verify(listener).securityContextChanged(setAuthentication(UsernamePasswordAuthenticationToken.class));
  }

  @Test
  public void loginWhenFormLoginConfiguredThenHasDefaultFailureUrl() throws Exception {
    this.infra.register(FormLoginConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(formLogin().user("invalid"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?error"));
		// @formatter:on
  }

  // gh-19128
  @Test
  public void loginWhenBuilderBeanWithBasePathThenLoginProcessingUrlIgnoresBasePath() throws Exception {
    this.infra.register(FormLoginBuilderBeanConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(formLogin().user("invalid"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?error"));
		// @formatter:on
  }

  @Test
  public void loginWhenFormLoginConfiguredThenHasDefaultSuccessUrl() throws Exception {
    this.infra.register(FormLoginConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(formLogin())
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/"));
		// @formatter:on
  }

  @Test
  public void getLoginPageWhenFormLoginConfiguredThenNotSecured() throws Exception {
    this.infra.register(FormLoginConfig.class).autowire();
    this.mockMvc.perform(get("/login")).andExpect(status().isFound());
  }

  @Test
  public void loginWhenFormLoginConfiguredThenSecured() throws Exception {
    this.infra.register(FormLoginConfig.class).autowire();
    this.mockMvc.perform(post("/login")).andExpect(status().isForbidden());
  }

  @Test
  public void requestProtectedWhenFormLoginConfiguredThenRedirectsToLogin() throws Exception {
    this.infra.register(FormLoginConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(get("/private"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login"));
		// @formatter:on
  }

  @Test
  public void loginWhenFormLoginDefaultsInLambdaThenHasDefaultUsernameAndPasswordParameterNames() throws Exception {
    this.infra.register(FormLoginInLambdaConfig.class).autowire();
    // @formatter:off
		SecurityMockMvcRequestBuilders.FormLoginRequestBuilder loginRequest = formLogin()
				.user("username", "user")
				.password("password", "password");
		this.mockMvc.perform(loginRequest)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/"));
		// @formatter:on
  }

  @Test
  public void loginWhenFormLoginDefaultsInLambdaThenHasDefaultFailureUrl() throws Exception {
    this.infra.register(FormLoginInLambdaConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(formLogin().user("invalid"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?error"));
		// @formatter:on
  }

  @Test
  public void loginWhenFormLoginDefaultsInLambdaThenHasDefaultSuccessUrl() throws Exception {
    this.infra.register(FormLoginInLambdaConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(formLogin())
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/"));
		// @formatter:on
  }

  @Test
  public void getLoginPageWhenFormLoginDefaultsInLambdaThenNotSecured() throws Exception {
    this.infra.register(FormLoginInLambdaConfig.class).autowire();
    this.mockMvc.perform(get("/login")).andExpect(status().isOk());
  }

  @Test
  public void loginWhenFormLoginDefaultsInLambdaThenSecured() throws Exception {
    this.infra.register(FormLoginInLambdaConfig.class).autowire();
    this.mockMvc.perform(post("/login")).andExpect(status().isForbidden());
  }

  @Test
  public void requestProtectedWhenFormLoginDefaultsInLambdaThenRedirectsToLogin() throws Exception {
    this.infra.register(FormLoginInLambdaConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(get("/private"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login"));
		// @formatter:on
  }

  @Test
  public void requestWithExistingSessionThenLoginRedirectOmitsSessionId() throws Exception {
    this.infra.register(FormLoginInLambdaConfig.class).autowire();
    this.mockMvc.perform(get("/private").session(new MockSession()))
            .andExpect(status().isFound())
            .andExpect(redirectedUrl("/login"));
  }

  @Test
  public void getLoginPageWhenFormLoginPermitAllThenPermittedAndNoRedirect() throws Exception {
    this.infra.register(FormLoginConfigPermitAll.class).autowire();
    // @formatter:off
		this.mockMvc.perform(get("/login"))
				.andExpect(status().isOk())
				.andExpect(redirectedUrl(null));
		// @formatter:on
  }

  @Test
  public void getLoginPageWithErrorQueryWhenFormLoginPermitAllThenPermittedAndNoRedirect() throws Exception {
    this.infra.register(FormLoginConfigPermitAll.class).autowire();
    // @formatter:off
		this.mockMvc.perform(get("/login?error"))
				.andExpect(status().isOk())
				.andExpect(redirectedUrl(null));
		// @formatter:on
  }

  @Test
  public void loginWhenFormLoginPermitAllAndInvalidUserThenRedirectsToLoginPageWithError() throws Exception {
    this.infra.register(FormLoginConfigPermitAll.class).autowire();
    // @formatter:off
		this.mockMvc.perform(formLogin().user("invalid"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?error"));
		// @formatter:on
  }

  @Test
  public void getLoginPageWhenCustomLoginPageThenPermittedAndNoRedirect() throws Exception {
    this.infra.register(FormLoginDefaultsConfig.class).autowire();
    this.mockMvc.perform(get("/authenticate")).andExpect(redirectedUrl(null));
  }

  @Test
  public void getLoginPageWithErrorQueryWhenCustomLoginPageThenPermittedAndNoRedirect() throws Exception {
    this.infra.register(FormLoginDefaultsConfig.class).autowire();
    this.mockMvc.perform(get("/authenticate?error")).andExpect(redirectedUrl(null));
  }

  @Test
  public void loginWhenCustomLoginPageAndInvalidUserThenRedirectsToCustomLoginPageWithError() throws Exception {
    this.infra.register(FormLoginDefaultsConfig.class).autowire();
    SecurityMockMvcRequestBuilders.FormLoginRequestBuilder request = formLogin("/authenticate").user("invalid");
    // @formatter:off
		this.mockMvc.perform(request)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/authenticate?error"));
		// @formatter:on
  }

  @Test
  public void logoutWhenCustomLoginPageThenRedirectsToCustomLoginPage() throws Exception {
    this.infra.register(FormLoginDefaultsConfig.class).autowire();
    this.mockMvc.perform(logout()).andExpect(redirectedUrl("/authenticate?logout"));
  }

  @Test
  public void getLoginPageWithLogoutQueryWhenCustomLoginPageThenPermittedAndNoRedirect() throws Exception {
    this.infra.register(FormLoginDefaultsConfig.class).autowire();
    this.mockMvc.perform(get("/authenticate?logout")).andExpect(redirectedUrl(null));
  }

  @Test
  public void getLoginPageWhenCustomLoginPageInLambdaThenPermittedAndNoRedirect() throws Exception {
    this.infra.register(FormLoginDefaultsInLambdaConfig.class).autowire();
    this.mockMvc.perform(get("/authenticate")).andExpect(redirectedUrl(null));
  }

  @Test
  public void loginWhenCustomLoginProcessingUrlThenRedirectsToHome() throws Exception {
    this.infra.register(FormLoginLoginProcessingUrlConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(formLogin("/loginCheck"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/"));
		// @formatter:on
  }

  @Test
  public void loginWhenCustomLoginProcessingUrlInLambdaThenRedirectsToHome() throws Exception {
    this.infra.register(FormLoginLoginProcessingUrlInLambdaConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(formLogin("/loginCheck"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/"));
		// @formatter:on
  }

  @Test
  public void requestWhenCustomPortMapperThenPortMapperUsed() throws Exception {
    FormLoginUsesPortMapperConfig.PORT_MAPPER = mock(PortMapper.class);
    given(FormLoginUsesPortMapperConfig.PORT_MAPPER.lookupHttpsPort(any())).willReturn(9443);
    this.infra.register(FormLoginUsesPortMapperConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(get("http://localhost:9090"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("https://localhost:9443/login"));
		// @formatter:on
    verify(FormLoginUsesPortMapperConfig.PORT_MAPPER).lookupHttpsPort(any());
  }

  @Test
  public void failureUrlWhenPermitAllAndFailureHandlerThenSecured() throws Exception {
    this.infra.register(PermitAllIgnoresFailureHandlerConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(get("/login?error"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login"));
		// @formatter:on
  }

  @Test
  public void formLoginWhenInvokedTwiceThenUsesOriginalUsernameParameter() throws Exception {
    this.infra.register(DuplicateInvocationsDoesNotOverrideConfig.class).autowire();
    SecurityMockMvcRequestBuilders.FormLoginRequestBuilder loginRequest = formLogin().user("custom-username",
            "user");
    this.mockMvc.perform(loginRequest).andExpect(authenticated());
  }

  @Test
  public void loginWhenInvalidLoginAndFailureForwardUrlThenForwardsToFailureForwardUrl() throws Exception {
    this.infra.register(FormLoginUserForwardAuthenticationSuccessAndFailureConfig.class).autowire();
    SecurityMockMvcRequestBuilders.FormLoginRequestBuilder loginRequest = formLogin().user("invalid");
    this.mockMvc.perform(loginRequest).andExpect(forwardedUrl("/failure_forward_url"));
  }

  @Test
  public void loginWhenSuccessForwardUrlThenForwardsToSuccessForwardUrl() throws Exception {
    this.infra.register(FormLoginUserForwardAuthenticationSuccessAndFailureConfig.class).autowire();
    this.mockMvc.perform(formLogin()).andExpect(forwardedUrl("/success_forward_url"));
  }

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnUsernamePasswordAuthenticationFilter() {
    ObjectPostProcessorConfig.objectPostProcessor = spy(ReflectingObjectPostProcessor.class);
    this.infra.register(ObjectPostProcessorConfig.class).autowire();
    verify(ObjectPostProcessorConfig.objectPostProcessor)
            .postProcess(any(UsernamePasswordAuthenticationFilter.class));
  }

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnLoginUrlAuthenticationEntryPoint() {
    ObjectPostProcessorConfig.objectPostProcessor = spy(ReflectingObjectPostProcessor.class);
    this.infra.register(ObjectPostProcessorConfig.class).autowire();
    verify(ObjectPostProcessorConfig.objectPostProcessor).postProcess(any(LoginUrlAuthenticationEntryPoint.class));
  }

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnExceptionTranslationFilter() {
    ObjectPostProcessorConfig.objectPostProcessor = spy(ReflectingObjectPostProcessor.class);
    this.infra.register(ObjectPostProcessorConfig.class).autowire();
    verify(ObjectPostProcessorConfig.objectPostProcessor).postProcess(any(ExceptionTranslationFilter.class));
  }

  @Test
  void requestWhenUnauthenticatedThenRequiresTwoSteps() throws Exception {
    this.infra.register(MfaDslConfig.class, UserConfig.class).autowire();
    UserDetails user = PasswordEncodedUser.user();
    this.mockMvc.perform(get("/profile").with(user(user)))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl(
                    "/login?factor.type=password&factor.type=ott&factor.reason=missing&factor.reason=missing"));
    this.mockMvc
            .perform(post("/ott/generate").param("username", "rod")
                    .with(user(user))
                    .with(SecurityMockMvcRequestCustomizers.csrf()))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/ott/sent"));
    this.mockMvc
            .perform(post("/login").param("username", "rod")
                    .param("password", "password")
                    .with(SecurityMockMvcRequestCustomizers.csrf()))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/"));
    user = PasswordEncodedUser.withUserDetails(user)
            .authorities("profile:read", FactorGrantedAuthority.OTT_AUTHORITY)
            .build();
    this.mockMvc.perform(get("/profile").with(user(user)))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/login?factor.type=password&factor.reason=missing"));
    user = PasswordEncodedUser.withUserDetails(user)
            .authorities("profile:read", FactorGrantedAuthority.PASSWORD_AUTHORITY)
            .build();
    this.mockMvc.perform(get("/profile").with(user(user)))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/login?factor.type=ott&factor.reason=missing"));
    user = PasswordEncodedUser.withUserDetails(user)
            .authorities("profile:read", FactorGrantedAuthority.PASSWORD_AUTHORITY,
                    FactorGrantedAuthority.OTT_AUTHORITY)
            .build();
    this.mockMvc.perform(get("/profile").with(user(user))).andExpect(status().isNotFound());
  }

  @Test
  void requestWhenUnauthenticatedX509ThenRequiresTwoSteps() throws Exception {
    this.infra.register(MfaDslX509Config.class, UserConfig.class, BasicMfaController.class).autowire();
    this.mockMvc.perform(get("/profile")).andExpect(status().is3xxRedirection());
    this.mockMvc.perform(get("/profile").with(user(User.withUsername("rod").authorities("profile:read").build())))
            .andExpect(status().isForbidden());
    this.mockMvc.perform(get("/login")).andExpect(status().isOk());
    this.mockMvc.perform(get("/profile").with(SecurityMockMvcRequestCustomizers.x509("rod.cer")))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/login?factor.type=password&factor.reason=missing"));
    this.mockMvc
            .perform(post("/login").param("username", "rod")
                    .param("password", "password")
                    .with(SecurityMockMvcRequestCustomizers.x509("rod.cer"))
                    .with(SecurityMockMvcRequestCustomizers.csrf()))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/"));
    UserDetails authorized = PasswordEncodedUser.withUsername("rod")
            .authorities("profile:read", FactorGrantedAuthority.X509_AUTHORITY,
                    FactorGrantedAuthority.PASSWORD_AUTHORITY)
            .build();
    this.mockMvc.perform(get("/profile").with(user(authorized))).andExpect(status().isOk());
  }

  @Configuration
  @EnableWebSecurity
  static class RequestCacheConfig {

    private RequestCache requestCache = mock(RequestCache.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.requestCache((cache) -> cache
					.requestCache(this.requestCache));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RequestCacheBeanConfig {

    @Bean
    RequestCache requestCache() {
      return mock(RequestCache.class);
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class FormLoginConfig {

    @Bean
    WebSecurityCustomizer webSecurityCustomizer() {
      return (web) -> web.ignoring().requestMatchers("/resources/**");
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.formLogin((login) -> login
					.loginPage("/login"));
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  // gh-19128
  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class FormLoginBuilderBeanConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      PathPatternRequestMatcherBuilderFactoryBean bean = new PathPatternRequestMatcherBuilderFactoryBean();
      bean.setBasePath("/spring");
      return bean;
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.formLogin(withDefaults());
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
  static class FormLoginInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasRole("USER")
				)
				.formLogin(withDefaults());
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
  static class FormLoginConfigPermitAll {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.formLogin((login) -> login
					.permitAll());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class FormLoginDefaultsConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.formLogin((login) -> login
					.loginPage("/authenticate")
					.permitAll())
				.logout((logout) -> logout
					.permitAll());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class FormLoginDefaultsInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasRole("USER")
				)
				.formLogin((formLogin) -> formLogin
						.loginPage("/authenticate")
						.permitAll()
				)
				.logout(LogoutConfigurer::permitAll);
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class FormLoginLoginProcessingUrlConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.formLogin((login) -> login
					.loginProcessingUrl("/loginCheck")
					.loginPage("/login")
					.defaultSuccessUrl("/", true)
					.passwordParameter("password")
					.usernameParameter("username")
					.permitAll())
				.logout((logout) -> logout
					.logoutSuccessUrl("/login")
					.logoutUrl("/logout")
					.deleteCookies("SESSION"));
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
  static class FormLoginLoginProcessingUrlInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
				)
				.formLogin((formLogin) -> formLogin
						.loginProcessingUrl("/loginCheck")
						.loginPage("/login")
						.defaultSuccessUrl("/", true)
						.permitAll()
				)
				.logout((logout) -> logout
						.logoutSuccessUrl("/login")
						.logoutUrl("/logout")
						.deleteCookies("SESSION")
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
  static class FormLoginUsesPortMapperConfig {

    static PortMapper PORT_MAPPER;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.formLogin((login) -> login
					.permitAll())
				.portMapper((mapper) -> mapper
					.portMapper(PORT_MAPPER));
			// @formatter:on
      LoginUrlAuthenticationEntryPoint authenticationEntryPoint = (LoginUrlAuthenticationEntryPoint) http
              .getConfigurer(FormLoginConfigurer.class)
              .getAuthenticationEntryPoint();
      authenticationEntryPoint.setForceHttps(true);
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class PermitAllIgnoresFailureHandlerConfig {

    static AuthenticationFailureHandler FAILURE_HANDLER = mock(AuthenticationFailureHandler.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.formLogin((login) -> login
					.failureHandler(FAILURE_HANDLER)
					.permitAll());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class DuplicateInvocationsDoesNotOverrideConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin((login) -> login
					.usernameParameter("custom-username"))
				.formLogin(withDefaults());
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
  static class FormLoginUserForwardAuthenticationSuccessAndFailureConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.csrf((csrf) -> csrf.disable())
              .authorizeHttpRequests((requests) -> requests
                      .anyRequest().authenticated())
              .formLogin((login) -> login
                      .failureForwardUrl("/failure_forward_url")
                      .successForwardUrl("/success_forward_url")
                      .permitAll());
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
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
				.exceptionHandling(withDefaults())
				.formLogin(withDefaults());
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
  static class MfaDslConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http,
            AuthorizationManagerFactory<RequestAuthorizationContext> authz) throws Exception {
      // @formatter:off
			http
				.formLogin(Customizer.withDefaults())
				.oneTimeTokenLogin(Customizer.withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
					.requestMatchers("/profile").access(authz.hasAuthority("profile:read"))
					.anyRequest().access(authz.authenticated())
				);
			return http.build();
			// @formatter:on
    }

    @Bean
    OneTimeTokenGenerationSuccessHandler tokenGenerationSuccessHandler() {
      return new RedirectOneTimeTokenGenerationSuccessHandler("/ott/sent");
    }

    @Bean
    AuthorizationManagerFactory<?> authz() {
      return new AuthorizationManagerFactory<>(FactorGrantedAuthority.PASSWORD_AUTHORITY,
              FactorGrantedAuthority.OTT_AUTHORITY);
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableMethodSecurity
  static class MfaDslX509Config {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http,
            AuthorizationManagerFactory<RequestAuthorizationContext> authz) throws Exception {
      // @formatter:off
			http
				.x509(Customizer.withDefaults())
				.formLogin(Customizer.withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().access(authz.authenticated())
				);
			return http.build();
			// @formatter:on
    }

    @Bean
    AuthorizationManagerFactory<?> authz() {
      return new AuthorizationManagerFactory<>(FactorGrantedAuthority.X509_AUTHORITY,
              FactorGrantedAuthority.PASSWORD_AUTHORITY);
    }

  }

  @Configuration
  static class UserConfig {

    @Bean
    UserDetails rod() {
      return PasswordEncodedUser.withUsername("rod").password("password").build();
    }

    @Bean
    UserDetailsService users(UserDetails user) {
      return new InMemoryUserDetailsManager(user);
    }

  }

  @RestController
  static class BasicMfaController {

    @GetMapping("/profile")
    @PreAuthorize("@authz.hasAuthority('profile:read')")
    String profile() {
      return "profile";
    }

  }

  public static class AuthorizationManagerFactory<T> {

    private final AuthorizationManager<T> authorities;

    AuthorizationManagerFactory(String... authorities) {
      this.authorities = AllAuthoritiesAuthorizationManager.hasAllAuthorities(authorities);
    }

    public AuthorizationManager<T> authenticated() {
      AuthenticatedAuthorizationManager<T> authenticated = AuthenticatedAuthorizationManager.authenticated();
      return AuthorizationManagers.allOf(new AuthorizationDecision(false), this.authorities, authenticated);
    }

    public AuthorizationManager<T> hasAuthority(String authority) {
      AuthorityAuthorizationManager<T> authorized = AuthorityAuthorizationManager.hasAuthority(authority);
      return AuthorizationManagers.allOf(new AuthorizationDecision(false), this.authorities, authorized);
    }

  }

}
