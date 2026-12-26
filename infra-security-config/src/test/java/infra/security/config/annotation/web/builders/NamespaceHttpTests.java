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

package infra.security.config.annotation.web.builders;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import javax.security.auth.Subject;
import javax.security.auth.login.LoginContext;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.jaas.JaasAuthenticationToken;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.annotation.web.configuration.WebSecurityCustomizer;
import infra.security.config.http.SessionCreationPolicy;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.DefaultSecurityFilterChain;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import infra.security.web.context.NullSecurityContextRepository;
import infra.security.web.jaasapi.JaasApiIntegrationFilter;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RegexRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.session.Session;
import infra.stereotype.Controller;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.authentication;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.user;
import static infra.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.forwardedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.header;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * Tests to verify that all the functionality of &lt;http&gt; attributes are present in
 * Java Config.
 *
 * @author Rob Winch
 * @author Joe Grandja
 */
@ExtendWith(InfraTestContextExtension.class)
public class NamespaceHttpTests {

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired
  private MockMvc mockMvc;

  @Test // http@access-denied-page
  public void configureWhenAccessDeniedPageSetAndRequestForbiddenThenForwardedToAccessDeniedPage() throws Exception {
    this.infra.register(AccessDeniedPageConfig.class).autowire();
    this.mockMvc.perform(get("/admin").with(user(PasswordEncodedUser.user())))
            .andExpect(status().isForbidden())
            .andExpect(forwardedUrl("/AccessDeniedPage"));
  }

  @Test // http@authentication-manager-ref
  public void configureWhenAuthenticationManagerProvidedThenVerifyUse() throws Exception {
    AuthenticationManagerRefConfig.AUTHENTICATION_MANAGER = mock(AuthenticationManager.class);
    this.infra.register(AuthenticationManagerRefConfig.class).autowire();
    this.mockMvc.perform(formLogin());
    verify(AuthenticationManagerRefConfig.AUTHENTICATION_MANAGER, times(1)).authenticate(any(Authentication.class));
  }

  @Test // http@create-session=always
  public void configureWhenSessionCreationPolicyAlwaysThenSessionCreatedOnRequest() throws Exception {
    this.infra.register(CreateSessionAlwaysConfig.class).autowire();
    MvcResult mvcResult = this.mockMvc.perform(get("/")).andReturn();
    Session session = mvcResult.getRequest().getSession(false);
    assertThat(session).isNotNull();
    assertThat(session.isNew()).isTrue();
  }

  @Test // http@create-session=stateless
  public void configureWhenSessionCreationPolicyStatelessThenSessionNotCreatedOnRequest() throws Exception {
    this.infra.register(CreateSessionStatelessConfig.class).autowire();
    MvcResult mvcResult = this.mockMvc.perform(get("/")).andReturn();
    Session session = mvcResult.getRequest().getSession(false);
    assertThat(session).isNull();
  }

  @Test // http@create-session=ifRequired
  public void configureWhenSessionCreationPolicyIfRequiredThenSessionCreatedWhenRequiredOnRequest() throws Exception {
    this.infra.register(IfRequiredConfig.class).autowire();
    MvcResult mvcResult = this.mockMvc.perform(get("/unsecure")).andReturn();
    Session session = mvcResult.getRequest().getSession(false);
    assertThat(session).isNull();
    mvcResult = this.mockMvc.perform(formLogin()).andReturn();
    session = mvcResult.getRequest().getSession(false);
    assertThat(session).isNotNull();
    assertThat(session.isNew()).isTrue();
  }

  @Test // http@create-session=never
  public void configureWhenSessionCreationPolicyNeverThenSessionNotCreatedOnRequest() throws Exception {
    this.infra.register(CreateSessionNeverConfig.class).autowire();
    MvcResult mvcResult = this.mockMvc.perform(get("/")).andReturn();
    Session session = mvcResult.getRequest().getSession(false);
    assertThat(session).isNull();
  }

  @Test // http@entry-point-ref
  public void configureWhenAuthenticationEntryPointSetAndRequestUnauthorizedThenRedirectedToAuthenticationEntryPoint()
          throws Exception {
    this.infra.register(EntryPointRefConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(get("/"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/entry-point"));
		// @formatter:on
  }

  @Test // http@jaas-api-provision
  public void configureWhenJaasApiIntegrationFilterAddedThenJaasSubjectObtained() throws Exception {
    LoginContext loginContext = mock(LoginContext.class);
    given(loginContext.getSubject()).willReturn(new Subject());
    JaasAuthenticationToken authenticationToken = mock(JaasAuthenticationToken.class);
    given(authenticationToken.isAuthenticated()).willReturn(true);
    given(authenticationToken.getLoginContext()).willReturn(loginContext);
    this.infra.register(JaasApiProvisionConfig.class).autowire();
    this.mockMvc.perform(get("/").with(authentication(authenticationToken)));
    verify(loginContext, times(1)).getSubject();
  }

  @Test // http@realm
  public void configureWhenHttpBasicAndRequestUnauthorizedThenReturnWWWAuthenticateWithRealm() throws Exception {
    this.infra.register(RealmConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(get("/"))
				.andExpect(status().isUnauthorized())
				.andExpect(header().string("WWW-Authenticate", "Basic realm=\"RealmConfig\", charset=\"UTF-8\""));
		// @formatter:on
  }

  @Test // http@request-matcher-ref ant
  public void configureWhenAntPatternMatchingThenPathPatternRequestMatcherUsed() {
    this.infra.register(RequestMatcherAntConfig.class).autowire();
    FilterChainProxy filterChainProxy = this.infra.getContext().getBean(FilterChainProxy.class);
    assertThat(filterChainProxy.getFilterChains().get(0)).isInstanceOf(DefaultSecurityFilterChain.class);
    DefaultSecurityFilterChain securityFilterChain = (DefaultSecurityFilterChain) filterChainProxy.getFilterChains()
            .get(0);
    assertThat(securityFilterChain.getRequestMatcher()).isInstanceOf(PathPatternRequestMatcher.class);
  }

  @Test // http@request-matcher-ref regex
  public void configureWhenRegexPatternMatchingThenRegexRequestMatcherUsed() {
    this.infra.register(RequestMatcherRegexConfig.class).autowire();
    FilterChainProxy filterChainProxy = this.infra.getContext().getBean(FilterChainProxy.class);
    assertThat(filterChainProxy.getFilterChains().get(0)).isInstanceOf(DefaultSecurityFilterChain.class);
    DefaultSecurityFilterChain securityFilterChain = (DefaultSecurityFilterChain) filterChainProxy.getFilterChains()
            .get(0);
    assertThat(securityFilterChain.getRequestMatcher()).isInstanceOf(RegexRequestMatcher.class);
  }

  @Test // http@request-matcher-ref
  public void configureWhenRequestMatcherProvidedThenRequestMatcherUsed() {
    this.infra.register(RequestMatcherRefConfig.class).autowire();
    FilterChainProxy filterChainProxy = this.infra.getContext().getBean(FilterChainProxy.class);
    assertThat(filterChainProxy.getFilterChains().get(0)).isInstanceOf(DefaultSecurityFilterChain.class);
    DefaultSecurityFilterChain securityFilterChain = (DefaultSecurityFilterChain) filterChainProxy.getFilterChains()
            .get(0);
    assertThat(securityFilterChain.getRequestMatcher())
            .isInstanceOf(RequestMatcherRefConfig.MyRequestMatcher.class);
  }

  @Test // http@security=none
  public void configureWhenIgnoredAntPatternsThenPathPatternRequestMatcherUsedWithNoFilters() {
    this.infra.register(SecurityNoneConfig.class).autowire();
    FilterChainProxy filterChainProxy = this.infra.getContext().getBean(FilterChainProxy.class);
    assertThat(filterChainProxy.getFilterChains().get(0)).isInstanceOf(DefaultSecurityFilterChain.class);
    DefaultSecurityFilterChain securityFilterChain = (DefaultSecurityFilterChain) filterChainProxy.getFilterChains()
            .get(0);
    assertThat(securityFilterChain.getRequestMatcher()).isInstanceOf(PathPatternRequestMatcher.class);
    assertThat(securityFilterChain.getRequestMatcher()).isEqualTo(pathPattern("/resources/**"));
    assertThat(securityFilterChain.getFilters()).isEmpty();
    assertThat(filterChainProxy.getFilterChains().get(1)).isInstanceOf(DefaultSecurityFilterChain.class);
    securityFilterChain = (DefaultSecurityFilterChain) filterChainProxy.getFilterChains().get(1);
    assertThat(securityFilterChain.getRequestMatcher()).isInstanceOf(PathPatternRequestMatcher.class);
    assertThat(securityFilterChain.getRequestMatcher()).isEqualTo(pathPattern("/public/**"));
    assertThat(securityFilterChain.getFilters()).isEmpty();
  }

  @Test // http@security-context-repository-ref
  public void configureWhenNullSecurityContextRepositoryThenSecurityContextNotSavedInSession() throws Exception {
    this.infra.register(SecurityContextRepoConfig.class).autowire();
    MvcResult mvcResult = this.mockMvc.perform(formLogin()).andReturn();
    Session session = mvcResult.getRequest().getSession(false);
    assertThat(session).isNull();
  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class AccessDeniedPageConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.requestMatchers("/admin").hasRole("ADMIN")
					.anyRequest().authenticated())
				.exceptionHandling((handling) -> handling
					.accessDeniedPage("/AccessDeniedPage"));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class AuthenticationManagerRefConfig {

    static AuthenticationManager AUTHENTICATION_MANAGER;

    @Bean
    AuthenticationManager authenticationManager() {
      return AUTHENTICATION_MANAGER;
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.formLogin(withDefaults());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CreateSessionAlwaysConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().permitAll())
				.sessionManagement((management) -> management
					.sessionCreationPolicy(SessionCreationPolicy.ALWAYS));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CreateSessionStatelessConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().permitAll())
				.sessionManagement((management) -> management
					.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class IfRequiredConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.requestMatchers("/unsecure").permitAll()
					.anyRequest().authenticated())
				.sessionManagement((management) -> management
					.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED))
				.formLogin(withDefaults());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CreateSessionNeverConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().anonymous())
				.sessionManagement((management) -> management
					.sessionCreationPolicy(SessionCreationPolicy.NEVER));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class EntryPointRefConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.exceptionHandling((handling) -> handling
					.authenticationEntryPoint(new LoginUrlAuthenticationEntryPoint("/entry-point")))
				.formLogin(withDefaults());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class JaasApiProvisionConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.addFilter(new JaasApiIntegrationFilter());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RealmConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.httpBasic((basic) -> basic
					.realmName("RealmConfig"));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RequestMatcherAntConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatcher(pathPattern("/api/**"));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RequestMatcherRegexConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatcher(new RegexRequestMatcher("/regex/.*", null));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RequestMatcherRefConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatcher(new MyRequestMatcher());
			return http.build();
			// @formatter:on
    }

    static class MyRequestMatcher implements RequestMatcher {

      @Override
      public boolean matches(ServerHttpExchange request) {
        return true;
      }

    }

  }

  @Configuration
  @EnableWebSecurity
  static class SecurityNoneConfig {

    @Bean
    WebSecurityCustomizer webSecurityCustomizer() {
      PathPatternRequestMatcher.Builder builder = PathPatternRequestMatcher.withDefaults();
      return (web) -> web.ignoring()
              .requestMatchers(builder.matcher("/resources/**"), builder.matcher("/public/**"));
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SecurityContextRepoConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.securityContext((context) -> context
					.securityContextRepository(new NullSecurityContextRepository()))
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
  static class ServletApiProvisionConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http
              .authorizeHttpRequests((requests) -> requests
                      .anyRequest().permitAll());
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ServletApiProvisionDefaultsConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().permitAll());
			return http.build();
			// @formatter:on
    }

  }

  @Controller
  static class MainController {

    static Class<? extends ServerHttpExchange> HTTP_SERVLET_REQUEST_TYPE;

    @GetMapping("/")
    String index(ServerHttpExchange request) {
      HTTP_SERVLET_REQUEST_TYPE = request.getClass();
      return "index";
    }

  }

}
