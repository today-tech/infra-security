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

import org.assertj.core.api.Condition;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.util.Objects;
import java.util.Optional;
import java.util.function.Predicate;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.test.context.annotation.SecurityTestExecutionListeners;
import infra.security.test.context.support.WithMockUser;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.logout.SimpleUrlLogoutSuccessHandler;
import infra.session.Session;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.ResultMatcher;
import infra.test.web.mock.request.MockHttpRequestBuilder;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.user;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.cookie;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests to verify that all the functionality of &lt;logout&gt; attributes is present
 *
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith({ InfraExtension.class, InfraTestContextExtension.class })
@SecurityTestExecutionListeners
public class NamespaceHttpLogoutTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  /**
   * http/logout equivalent
   */
  @Test
  @WithMockUser
  public void logoutWhenUsingDefaultsThenMatchesNamespace() throws Exception {
    this.spring.register(HttpLogoutConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(post("/logout").with(csrf()))
				.andExpect(authenticated(false))
				.andExpect(redirectedUrl("/login?logout"))
				.andExpect(noCookies())
				.andExpect(session(Objects::isNull));
		// @formatter:on
  }

  @Test
  @WithMockUser
  public void logoutWhenDisabledInLambdaThenRespondsWithNotFound() throws Exception {
    this.spring.register(HttpLogoutDisabledInLambdaConfig.class).autowire();
    MockHttpRequestBuilder logoutRequest = post("/logout").with(csrf()).with(user("user"));
    this.mvc.perform(logoutRequest).andExpect(status().isNotFound());
  }

  /**
   * http/logout custom
   */
  @Test
  @WithMockUser
  public void logoutWhenUsingVariousCustomizationsMatchesNamespace() throws Exception {
    this.spring.register(CustomHttpLogoutConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(post("/custom-logout").with(csrf()))
				.andExpect(authenticated(false))
				.andExpect(redirectedUrl("/logout-success"))
				.andExpect((result) -> assertThat(result.getResponse().getCookies()).hasSize(1))
				.andExpect(cookie().maxAge("remove", 0))
				.andExpect(session(Objects::nonNull));
		// @formatter:on
  }

  @Test
  @WithMockUser
  public void logoutWhenUsingVariousCustomizationsInLambdaThenMatchesNamespace() throws Exception {
    this.spring.register(CustomHttpLogoutInLambdaConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(post("/custom-logout").with(csrf()))
				.andExpect(authenticated(false))
				.andExpect(redirectedUrl("/logout-success"))
				.andExpect((result) -> assertThat(result.getResponse().getCookies()).hasSize(1))
				.andExpect(cookie().maxAge("remove", 0))
				.andExpect(session(Objects::nonNull));
		// @formatter:on
  }

  /**
   * http/logout@success-handler-ref
   */
  @Test
  @WithMockUser
  public void logoutWhenUsingSuccessHandlerRefThenMatchesNamespace() throws Exception {
    this.spring.register(SuccessHandlerRefHttpLogoutConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(post("/logout").with(csrf()))
				.andExpect(authenticated(false))
				.andExpect(redirectedUrl("/SuccessHandlerRefHttpLogoutConfig"))
				.andExpect(noCookies())
				.andExpect(session(Objects::isNull));
		// @formatter:on
  }

  @Test
  @WithMockUser
  public void logoutWhenUsingSuccessHandlerRefInLambdaThenMatchesNamespace() throws Exception {
    this.spring.register(SuccessHandlerRefHttpLogoutInLambdaConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(post("/logout").with(csrf()))
				.andExpect(authenticated(false))
				.andExpect(redirectedUrl("/SuccessHandlerRefHttpLogoutConfig"))
				.andExpect(noCookies())
				.andExpect(session(Objects::isNull));
		// @formatter:on
  }

  ResultMatcher authenticated(boolean authenticated) {
    return (result) -> assertThat(Optional.ofNullable(SecurityContextHolder.getContext().getAuthentication())
            .map(Authentication::isAuthenticated)
            .orElse(false)).isEqualTo(authenticated);
  }

  ResultMatcher noCookies() {
    return (result) -> assertThat(result.getResponse().getCookies()).isEmpty();
  }

  ResultMatcher session(Predicate<Session> sessionPredicate) {
    return (result) -> assertThat(result.getRequest().getSession(false))
            .is(new Condition<>(sessionPredicate, "sessionPredicate failed"));
  }

  @Configuration
  @EnableWebSecurity
  static class HttpLogoutConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class HttpLogoutDisabledInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.logout(AbstractHttpConfigurer::disable);
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CustomHttpLogoutConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.logout((logout) -> logout
					.deleteCookies("remove") // logout@delete-cookies
					.invalidateSession(false) // logout@invalidate-session=false (default is true)
					.logoutUrl("/custom-logout") // logout@logout-url (default is /logout)
					.logoutSuccessUrl("/logout-success"));
			return http.build(); // logout@success-url (default is /login?logout)
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CustomHttpLogoutInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.logout((logout) -> logout.deleteCookies("remove")
							.invalidateSession(false)
							.logoutUrl("/custom-logout")
							.logoutSuccessUrl("/logout-success")
				);
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SuccessHandlerRefHttpLogoutConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      SimpleUrlLogoutSuccessHandler logoutSuccessHandler = new SimpleUrlLogoutSuccessHandler();
      logoutSuccessHandler.setDefaultTargetUrl("/SuccessHandlerRefHttpLogoutConfig");
      // @formatter:off
			http
				.logout((logout) -> logout
					.logoutSuccessHandler(logoutSuccessHandler));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SuccessHandlerRefHttpLogoutInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      SimpleUrlLogoutSuccessHandler logoutSuccessHandler = new SimpleUrlLogoutSuccessHandler();
      logoutSuccessHandler.setDefaultTargetUrl("/SuccessHandlerRefHttpLogoutConfig");
      // @formatter:off
			http
				.logout((logout) -> logout.logoutSuccessHandler(logoutSuccessHandler));
			return http.build();
			// @formatter:on
    }

  }

}
