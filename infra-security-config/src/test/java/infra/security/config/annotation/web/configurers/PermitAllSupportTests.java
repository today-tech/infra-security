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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.config.annotation.web.configurers;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.BeanCreationException;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.core.Ordered;
import infra.core.annotation.Order;
import infra.security.config.Customizer;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;
import infra.web.filter.ForwardedHeaderFilter;

import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.user;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Rob Winch
 * @author Josh Cummings
 *
 */
@ExtendWith(InfraTestContextExtension.class)
public class PermitAllSupportTests {

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired
  private MockMvc mvc;

  @Test
  public void performWhenUsingPermitAllExactUrlRequestMatcherThenMatchesExactUrl() throws Exception {
    this.infra.register(PermitAllConfig.class).autowire();
    this.mvc.perform(get("/xyz")).andExpect(status().isNotFound());
    this.mvc.perform(get("/xyz?def")).andExpect(status().isFound());
    this.mvc.perform(post("/abc?def").with(csrf())).andExpect(status().isNotFound());
    this.mvc.perform(get("/abc").with(csrf())).andExpect(status().isFound());
    this.mvc.perform(get("/app/xyz")).andExpect(status().isFound());
  }

  @Test
  void defaultLoginAndLogoutUseForwardedApplicationPath() throws Exception {
    this.infra.register(DefaultLoginConfig.class, PrefixFilter.class).mockMvcWithDispatcherFilters().autowire();
    this.mvc.perform(get("/private").header("X-Forwarded-Prefix", "/app"))
            .andExpect(redirectedUrl("http://localhost/app/login"));
    this.mvc.perform(get("/login").header("X-Forwarded-Prefix", "/app"))
            .andExpect(status().isOk())
            .andExpect(result -> assertThat(result.getResponse().getContentAsString()).contains("action=\"/app/login\""));
    this.mvc.perform(get("/default-ui.css").header("X-Forwarded-Prefix", "/app")).andExpect(status().isOk());
    this.mvc.perform(post("/login").header("X-Forwarded-Prefix", "/app")
                    .param("username", "user").param("password", "password").with(csrf()))
            .andExpect(redirectedUrl("http://localhost/app/"));
    this.mvc.perform(post("/logout").header("X-Forwarded-Prefix", "/app").with(user("user")).with(csrf()))
            .andExpect(redirectedUrl("http://localhost/app/login?logout"));
  }

  @Test
  void permitAllDoesNotExposeAnotherMvcControllerUnderForwardedPrefix() throws Exception {
    this.infra.register(PermitAllConfig.class, TestController.class, PrefixFilter.class)
            .mockMvcWithDispatcherFilters().autowire();
    this.mvc.perform(get("/xyz"))
            .andExpect(status().isOk()).andExpect(content().string("application"));
    this.mvc.perform(get("/xyz").header("X-Forwarded-Prefix", "/app")).andExpect(status().isFound());
    this.mvc.perform(get("/xyz").header("X-Forwarded-Prefix", "/app").with(user("user")))
            .andExpect(status().isOk()).andExpect(content().string("full"));
  }

  @Order(Ordered.HIGHEST_PRECEDENCE)
  static class PrefixFilter extends ForwardedHeaderFilter {
    PrefixFilter() {
      super(false);
      setUseForwardedPrefix(true);
    }
  }

  @EnableWebMvc
  @RestController
  static class TestController {
    @GetMapping("/xyz")
    String application() {
      return "application";
    }

    @GetMapping("/app/xyz")
    String full() {
      return "full";
    }
  }

  @Test
  public void configureWhenNotAuthorizeRequestsThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.infra.register(NoAuthorizedUrlsConfig.class).autowire())
            .withMessageContaining(
                    "permitAll only works with HttpSecurity.authorizeHttpRequests(). Please define one.");
  }

  @Configuration
  @EnableWebSecurity
  static class DefaultLoginConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
              .formLogin(Customizer.withDefaults()).build();
    }

    @Bean
    UserDetailsService users() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class PermitAllConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.formLogin((login) -> login
					.loginPage("/xyz").permitAll()
					.loginProcessingUrl("/abc?def").permitAll());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NoAuthorizedUrlsConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin((login) -> login
					.permitAll());
			return http.build();
			// @formatter:on
    }

  }

}
