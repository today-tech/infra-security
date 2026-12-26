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
import infra.http.HttpStatus;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.test.context.annotation.SecurityTestExecutionListeners;
import infra.security.test.context.support.WithMockUser;
import infra.security.web.SecurityFilterChain;
import infra.security.web.access.AccessDeniedHandler;
import infra.security.web.access.AccessDeniedHandlerImpl;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockMvcRequestBuilders;

import static infra.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;
import static infra.test.web.mock.request.MockMvcRequestBuilders.*;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * @author Josh Cummings
 */
@ExtendWith({ InfraExtension.class, InfraTestContextExtension.class })
@SecurityTestExecutionListeners
public class ExceptionHandlingConfigurerAccessDeniedHandlerTests {

  @Autowired
  MockMvc mvc;

  public final InfraTestContext spring = new InfraTestContext(this);

  @Test
  @WithMockUser(roles = "ANYTHING")
  public void getWhenAccessDeniedOverriddenThenCustomizesResponseByRequest() throws Exception {
    this.spring.register(RequestMatcherBasedAccessDeniedHandlerConfig.class).autowire();
    this.mvc.perform(get("/hello")).andExpect(status().isIAmATeapot());
    this.mvc.perform(get("/goodbye")).andExpect(status().isForbidden());
  }

  @Test
  @WithMockUser(roles = "ANYTHING")
  public void getWhenAccessDeniedOverriddenInLambdaThenCustomizesResponseByRequest() throws Exception {
    this.spring.register(RequestMatcherBasedAccessDeniedHandlerInLambdaConfig.class).autowire();
    this.mvc.perform(get("/hello")).andExpect(status().isIAmATeapot());
    this.mvc.perform(get("/goodbye")).andExpect(status().isForbidden());
  }

  @Test
  @WithMockUser(roles = "ANYTHING")
  public void getWhenAccessDeniedOverriddenByOnlyOneHandlerThenAllRequestsUseThatHandler() throws Exception {
    this.spring.register(SingleRequestMatcherAccessDeniedHandlerConfig.class).autowire();
    this.mvc.perform(get("/hello")).andExpect(status().isIAmATeapot());
    this.mvc.perform(get("/goodbye")).andExpect(status().isIAmATeapot());
  }

  @Configuration
  @EnableWebSecurity
  static class RequestMatcherBasedAccessDeniedHandlerConfig {

    AccessDeniedHandler teapotDeniedHandler = (request, exception) -> request
            .setStatus(HttpStatus.I_AM_A_TEAPOT.value());

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().denyAll())
				.exceptionHandling((handling) -> handling
					.defaultAccessDeniedHandlerFor(
						this.teapotDeniedHandler,
							pathPattern("/hello/**"))
					.defaultAccessDeniedHandlerFor(
						new AccessDeniedHandlerImpl(),
						AnyRequestMatcher.INSTANCE));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RequestMatcherBasedAccessDeniedHandlerInLambdaConfig {

    AccessDeniedHandler teapotDeniedHandler = (request, exception) -> request
            .setStatus(HttpStatus.I_AM_A_TEAPOT.value());

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().denyAll()
				)
				.exceptionHandling((exceptionHandling) -> exceptionHandling
						.defaultAccessDeniedHandlerFor(
								this.teapotDeniedHandler,
								pathPattern("/hello/**")
						)
						.defaultAccessDeniedHandlerFor(
								new AccessDeniedHandlerImpl(),
								AnyRequestMatcher.INSTANCE
						)
				);
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SingleRequestMatcherAccessDeniedHandlerConfig {

    AccessDeniedHandler teapotDeniedHandler = (request, exception) -> request
            .setStatus(HttpStatus.I_AM_A_TEAPOT.value());

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().denyAll())
				.exceptionHandling((handling) -> handling
					.defaultAccessDeniedHandlerFor(
						this.teapotDeniedHandler,
							pathPattern("/hello/**")));
			return http.build();
			// @formatter:on
    }

  }

}
