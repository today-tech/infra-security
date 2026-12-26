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

import infra.beans.factory.BeanCreationException;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockHttpRequestBuilder;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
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
    MockHttpRequestBuilder request = get("/app/xyz");
    this.mvc.perform(request).andExpect(status().isNotFound());
    MockHttpRequestBuilder getWithQuery = get("/app/xyz?def");
    this.mvc.perform(getWithQuery).andExpect(status().isFound());
    MockHttpRequestBuilder postWithQueryAndCsrf = post("/app/abc?def").with(csrf());
    this.mvc.perform(postWithQueryAndCsrf).andExpect(status().isNotFound());
    MockHttpRequestBuilder getWithCsrf = get("/app/abc").with(csrf());
    this.mvc.perform(getWithCsrf).andExpect(status().isFound());
  }

  @Test
  public void performWhenUsingPermitAllExactUrlRequestMatcherThenMatchesExactUrlWithAuthorizeHttp() throws Exception {
    this.infra.register(PermitAllConfigAuthorizeHttpRequests.class).autowire();
    MockHttpRequestBuilder request = get("/app/xyz");
    this.mvc.perform(request).andExpect(status().isNotFound());
    MockHttpRequestBuilder getWithQuery = get("/app/xyz?def");
    this.mvc.perform(getWithQuery).andExpect(status().isFound());
    MockHttpRequestBuilder postWithQueryAndCsrf = post("/app/abc?def").with(csrf());
    this.mvc.perform(postWithQueryAndCsrf).andExpect(status().isNotFound());
    MockHttpRequestBuilder getWithCsrf = get("/app/abc").with(csrf());
    this.mvc.perform(getWithCsrf).andExpect(status().isFound());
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
  static class PermitAllConfigAuthorizeHttpRequests {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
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
