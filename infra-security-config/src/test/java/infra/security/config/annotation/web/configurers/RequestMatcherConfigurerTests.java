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
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;

import static infra.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * Tests for {@link HttpSecurity.RequestMatcherConfigurer}
 *
 * @author Rob Winch
 * @author Eleftheria Stein
 */
@ExtendWith(InfraTestContextExtension.class)
public class RequestMatcherConfigurerTests {

	public final InfraTestContext spring = new InfraTestContext(this);

	@Autowired
	MockMvc mvc;

	// SEC-2908
	@Test
	public void authorizeRequestsWhenInvokedMultipleTimesThenChainsPaths() throws Exception {
		this.spring.register(Sec2908Config.class).autowire();
		// @formatter:off
		this.mvc.perform(get("/oauth/abc"))
				.andExpect(status().isForbidden());
		this.mvc.perform(get("/api/abc"))
				.andExpect(status().isForbidden());
		// @formatter:on
	}

	@Test
	public void authorizeRequestsWhenInvokedMultipleTimesInLambdaThenChainsPaths() throws Exception {
		this.spring.register(AuthorizeRequestInLambdaConfig.class).autowire();
		// @formatter:off
		this.mvc.perform(get("/oauth/abc"))
				.andExpect(status().isForbidden());
		this.mvc.perform(get("/api/abc"))
				.andExpect(status().isForbidden());
		// @formatter:on
	}

	@Configuration
	@EnableWebSecurity
	static class Sec2908Config {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.securityMatchers((security) -> security
					.requestMatchers(pathPattern("/api/**")))
				.securityMatchers((security) -> security
					.requestMatchers(pathPattern("/oauth/**")))
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().denyAll());
			return http.build();
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	static class AuthorizeRequestInLambdaConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.securityMatchers((secure) -> secure
						.requestMatchers(pathPattern("/api/**"))
				)
				.securityMatchers((securityMatchers) -> securityMatchers
						.requestMatchers(pathPattern("/oauth/**"))
				)
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().denyAll()
				);
			return http.build();
			// @formatter:on
		}

	}

}
