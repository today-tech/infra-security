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
import infra.security.config.http.SessionCreationPolicy;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;

import static org.assertj.core.api.Assertions.assertThat;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class SessionManagementConfigurerSessionCreationPolicyTests {

	@Autowired
	MockMvc mvc;

	public final InfraTestContext spring = new InfraTestContext(this);

	@Test
	public void getWhenSharedObjectSessionCreationPolicyConfigurationThenOverrides() throws Exception {
		this.spring.register(StatelessCreateSessionSharedObjectConfig.class).autowire();
		MvcResult result = this.mvc.perform(get("/")).andReturn();
		assertThat(result.getRequest().getSession(false)).isNull();
	}

	@Test
	public void getWhenUserSessionCreationPolicyConfigurationThenOverrides() throws Exception {
		this.spring.register(StatelessCreateSessionUserConfig.class).autowire();
		MvcResult result = this.mvc.perform(get("/")).andReturn();
		assertThat(result.getRequest().getSession(false)).isNull();
	}

	@Test
	public void getWhenDefaultsThenLoginChallengeCreatesSession() throws Exception {
		this.spring.register(DefaultConfig.class, BasicController.class).autowire();
		// @formatter:off
		MvcResult result = this.mvc.perform(get("/"))
				.andExpect(status().isUnauthorized())
				.andReturn();
		// @formatter:on
		assertThat(result.getRequest().getSession(false)).isNotNull();
	}

	@Configuration
	@EnableWebSecurity
	static class StatelessCreateSessionSharedObjectConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			http.setSharedObject(SessionCreationPolicy.class, SessionCreationPolicy.STATELESS);
			return http.build();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class StatelessCreateSessionUserConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.sessionManagement((management) -> management.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
			// @formatter:on
			http.setSharedObject(SessionCreationPolicy.class, SessionCreationPolicy.ALWAYS);
			return http.build();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class DefaultConfig {

	}

	@RestController
	static class BasicController {

		@GetMapping("/")
		String root() {
			return "ok";
		}

	}

}
