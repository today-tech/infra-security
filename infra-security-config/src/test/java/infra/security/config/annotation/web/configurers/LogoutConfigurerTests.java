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

import org.apache.http.HttpHeaders;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.BeanCreationException;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.http.MediaType;
import infra.security.config.Customizer;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.SecurityContextChangedListenerConfig;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.config.web.PathPatternRequestMatcherBuilderFactoryBean;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.RememberMeServices;
import infra.security.web.authentication.logout.LogoutFilter;
import infra.security.web.authentication.logout.LogoutSuccessHandler;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.util.matcher.RequestMatcher;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.user;
import static infra.test.web.mock.request.MockMvcRequestBuilders.delete;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.request.MockMvcRequestBuilders.put;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link LogoutConfigurer}
 *
 * @author Rob Winch
 * @author Eleftheria Stein
 */
@ExtendWith(InfraTestContextExtension.class)
public class LogoutConfigurerTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void configureWhenDefaultLogoutSuccessHandlerForHasNullLogoutHandlerThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.spring.register(NullLogoutSuccessHandlerConfig.class).autowire())
            .withRootCauseInstanceOf(IllegalArgumentException.class);
  }

  @Test
  public void configureWhenDefaultLogoutSuccessHandlerForHasNullLogoutHandlerInLambdaThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.spring.register(NullLogoutSuccessHandlerInLambdaConfig.class).autowire())
            .withRootCauseInstanceOf(IllegalArgumentException.class);
  }

  @Test
  public void configureWhenDefaultLogoutSuccessHandlerForHasNullMatcherThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.spring.register(NullMatcherConfig.class).autowire())
            .withRootCauseInstanceOf(IllegalArgumentException.class);
  }

  @Test
  public void configureWhenDefaultLogoutSuccessHandlerForHasNullMatcherInLambdaThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.spring.register(NullMatcherInLambdaConfig.class).autowire())
            .withRootCauseInstanceOf(IllegalArgumentException.class);
  }

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnLogoutFilter() {
    this.spring.register(ObjectPostProcessorConfig.class).autowire();
    ObjectPostProcessor<Object> objectPostProcessor = this.spring.getContext()
            .getBean(ObjectPostProcessorConfig.class).objectPostProcessor;
    verify(objectPostProcessor).postProcess(any(LogoutFilter.class));
  }

  @Test
  public void logoutWhenInvokedTwiceThenUsesOriginalLogoutUrl() throws Exception {
    this.spring.register(DuplicateDoesNotOverrideConfig.class).autowire();
    MockHttpRequestBuilder logoutRequest = post("/custom/logout").with(csrf());
    // @formatter:off
		this.mvc.perform(logoutRequest)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  // gh-19128
  @Test
  public void logoutWhenBuilderBeanWithBasePathThenLogoutUrlIgnoresBasePath() throws Exception {
    this.spring.register(LogoutBuilderBeanConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(post("/logout").with(csrf()))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  // SEC-2311
  @Test
  public void logoutWhenGetRequestAndCsrfDisabledThenRedirectsToLogin() throws Exception {
    this.spring.register(CsrfDisabledConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(get("/logout"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  @Test
  public void logoutWhenPostRequestAndCsrfDisabledThenRedirectsToLogin() throws Exception {
    this.spring.register(CsrfDisabledConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(post("/logout"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  @Test
  public void logoutWhenPutRequestAndCsrfDisabledThenRedirectsToLogin() throws Exception {
    this.spring.register(CsrfDisabledConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(put("/logout"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  @Test
  public void logoutWhenDeleteRequestAndCsrfDisabledThenRedirectsToLogin() throws Exception {
    this.spring.register(CsrfDisabledConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(delete("/logout"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  @Test
  public void logoutWhenGetRequestAndCsrfDisabledAndCustomLogoutUrlThenRedirectsToLogin() throws Exception {
    this.spring.register(CsrfDisabledAndCustomLogoutConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(get("/custom/logout"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  @Test
  public void logoutWhenPostRequestAndCsrfDisabledAndCustomLogoutUrlThenRedirectsToLogin() throws Exception {
    this.spring.register(CsrfDisabledAndCustomLogoutConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(post("/custom/logout"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  @Test
  public void logoutWhenPutRequestAndCsrfDisabledAndCustomLogoutUrlThenRedirectsToLogin() throws Exception {
    this.spring.register(CsrfDisabledAndCustomLogoutConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(put("/custom/logout"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  @Test
  public void logoutWhenDeleteRequestAndCsrfDisabledAndCustomLogoutUrlThenRedirectsToLogin() throws Exception {
    this.spring.register(CsrfDisabledAndCustomLogoutConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(delete("/custom/logout"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  @Test
  public void logoutWhenCustomLogoutUrlInLambdaThenRedirectsToLogin() throws Exception {
    this.spring.register(CsrfDisabledAndCustomLogoutInLambdaConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(get("/custom/logout"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  // SEC-3170
  @Test
  public void configureWhenLogoutHandlerNullThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.spring.register(NullLogoutHandlerConfig.class).autowire())
            .withRootCauseInstanceOf(IllegalArgumentException.class);
  }

  @Test
  public void configureWhenLogoutHandlerNullInLambdaThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.spring.register(NullLogoutHandlerInLambdaConfig.class).autowire())
            .withRootCauseInstanceOf(IllegalArgumentException.class);
  }

  // SEC-3170
  @Test
  public void rememberMeWhenRememberMeServicesNotLogoutHandlerThenRedirectsToLogin() throws Exception {
    this.spring.register(RememberMeNoLogoutHandler.class).autowire();
    this.mvc.perform(post("/logout").with(csrf()))
            .andExpect(status().isFound())
            .andExpect(redirectedUrl("/login?logout"));
  }

  @Test
  public void logoutWhenAcceptTextHtmlThenRedirectsToLogin() throws Exception {
    this.spring.register(BasicSecurityConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder logoutRequest = post("/logout")
				.with(csrf())
				.with(user("user"))
				.header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML_VALUE);
		this.mvc.perform(logoutRequest)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  @Test
  public void logoutWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
    this.spring.register(BasicSecurityConfig.class, SecurityContextChangedListenerConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder logoutRequest = post("/logout")
				.with(csrf())
				.with(user("user"))
				.header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML_VALUE);
		this.mvc.perform(logoutRequest)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
    SecurityContextHolderStrategy strategy = this.spring.getContext().getBean(SecurityContextHolderStrategy.class);
    verify(strategy, atLeastOnce()).getContext();
  }

  // gh-3282
  @Test
  public void logoutWhenAcceptApplicationJsonThenReturnsStatusNoContent() throws Exception {
    this.spring.register(BasicSecurityConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = post("/logout")
				.with(csrf())
				.with(user("user"))
				.header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE);
		// @formatter:on
    this.mvc.perform(request).andExpect(status().isNoContent());
  }

  // gh-4831
  @Test
  public void logoutWhenAcceptAllThenReturnsStatusNoContent() throws Exception {
    this.spring.register(BasicSecurityConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder logoutRequest = post("/logout")
				.with(csrf())
				.with(user("user"))
				.header(HttpHeaders.ACCEPT, MediaType.ALL_VALUE);
		// @formatter:on
    this.mvc.perform(logoutRequest).andExpect(status().isNoContent());
  }

  // gh-3902
  @Test
  public void logoutWhenAcceptFromChromeThenRedirectsToLogin() throws Exception {
    this.spring.register(BasicSecurityConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = post("/logout")
				.with(csrf())
				.with(user("user"))
				.header(HttpHeaders.ACCEPT, "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8");
		this.mvc.perform(request)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
  }

  // gh-3997
  @Test
  public void logoutWhenXMLHttpRequestThenReturnsStatusNoContent() throws Exception {
    this.spring.register(BasicSecurityConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = post("/logout")
				.with(csrf())
				.with(user("user"))
				.header(HttpHeaders.ACCEPT, "text/html,application/json")
				.header("X-Requested-With", "XMLHttpRequest");
		// @formatter:on
    this.mvc.perform(request).andExpect(status().isNoContent());
  }

  @Test
  public void logoutWhenDisabledThenLogoutUrlNotFound() throws Exception {
    this.spring.register(LogoutDisabledConfig.class).autowire();
    this.mvc.perform(post("/logout").with(csrf())).andExpect(status().isNotFound());
  }

  @Test
  public void logoutWhenCustomSecurityContextRepositoryThenUses() throws Exception {
    CustomSecurityContextRepositoryConfig.repository = mock(SecurityContextRepository.class);
    this.spring.register(CustomSecurityContextRepositoryConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder logoutRequest = post("/logout")
				.with(csrf())
				.with(user("user"))
				.header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML_VALUE);
		this.mvc.perform(logoutRequest)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"));
		// @formatter:on
    int invocationCount = 2; // 1 from user() post processor and 1 from
    // SecurityContextLogoutHandler
    verify(CustomSecurityContextRepositoryConfig.repository, times(invocationCount)).saveContext(any(),
            any(ServerHttpExchange.class));
  }

  @Test
  public void logoutWhenNoSecurityContextRepositoryThenHttpSessionSecurityContextRepository() throws Exception {
    this.spring.register(InvalidateHttpSessionFalseConfig.class).autowire();
    MockSession session = mock(MockSession.class);
    // @formatter:off
		MockHttpRequestBuilder logoutRequest = post("/logout")
				.with(csrf())
				.with(user("user"))
				.session(session)
				.header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML_VALUE);
		this.mvc.perform(logoutRequest)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login?logout"))
				.andReturn();
		// @formatter:on
    verify(session).removeAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY);
  }

  @Configuration
  @EnableWebSecurity
  static class InvalidateHttpSessionFalseConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.logout((logout) -> logout.invalidateSession(false))
				.securityContext((context) -> {

        });
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CustomSecurityContextRepositoryConfig {

    static SecurityContextRepository repository;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.logout(Customizer.withDefaults())
				.securityContext((context) -> context
					.securityContextRepository(repository)
				);
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NullLogoutSuccessHandlerConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.logout((logout) -> logout
					.defaultLogoutSuccessHandlerFor(null, mock(RequestMatcher.class)));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NullLogoutSuccessHandlerInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.logout((logout) -> logout.defaultLogoutSuccessHandlerFor(null, mock(RequestMatcher.class))
				);
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NullMatcherConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.logout((logout) -> logout
					.defaultLogoutSuccessHandlerFor(mock(LogoutSuccessHandler.class), null));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NullMatcherInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.logout((logout) -> logout.defaultLogoutSuccessHandlerFor(mock(LogoutSuccessHandler.class), null)
				);
			return http.build();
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
				.logout(withDefaults());
			return http.build();
			// @formatter:on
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

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.logout((logout) -> logout
					.logoutUrl("/custom/logout"))
				.logout(withDefaults());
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
  static class LogoutBuilderBeanConfig {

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
				.logout(withDefaults());
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CsrfDisabledConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.csrf((csrf) -> csrf
					.disable())
				.logout(withDefaults());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CsrfDisabledAndCustomLogoutConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.csrf((csrf) -> csrf
					.disable())
				.logout((logout) -> logout
					.logoutUrl("/custom/logout"));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CsrfDisabledAndCustomLogoutInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.csrf((csrf) -> csrf
					.disable())
				.logout((logout) -> logout.logoutUrl("/custom/logout"));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NullLogoutHandlerConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.logout((logout) -> logout
					.addLogoutHandler(null));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NullLogoutHandlerInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.logout((logout) -> logout.addLogoutHandler(null));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RememberMeNoLogoutHandler {

    static RememberMeServices REMEMBER_ME = mock(RememberMeServices.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.rememberMe((me) -> me
					.rememberMeServices(REMEMBER_ME));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class BasicSecurityConfig {

  }

  @Configuration
  @EnableWebSecurity
  static class LogoutDisabledConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.logout((logout) -> logout
					.disable());
			return http.build();
			// @formatter:on
    }

  }

}
