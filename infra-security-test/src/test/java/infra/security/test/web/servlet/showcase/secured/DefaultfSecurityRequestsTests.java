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

package infra.security.test.web.servlet.showcase.secured;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.web.SecurityFilterChain;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.servlet.setup.MockMvcBuilders;
import infra.context.ApplicationContext;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.anonymous;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.user;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static infra.security.test.web.servlet.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

@ExtendWith(InfraExtension.class)
@ContextConfiguration(classes = DefaultfSecurityRequestsTests.Config.class)
@WebAppConfiguration
public class DefaultfSecurityRequestsTests {

	@Autowired
	private ApplicationContext context;

	private MockMvc mvc;

	@BeforeEach
	public void setup() {
		this.mvc = MockMvcBuilders.webAppContextSetup(this.context)
			.defaultRequest(get("/").with(user("user").roles("ADMIN")))
			.apply(infraSecurity())
			.build();
	}

	@Test
	public void requestProtectedUrlWithUser() throws Exception {
		this.mvc.perform(get("/"))
			// Ensure we got past Security
			.andExpect(status().isNotFound())
			// Ensure it appears we are authenticated with user
			.andExpect(authenticated().withUsername("user"));
	}

	@Test
	public void requestProtectedUrlWithAdmin() throws Exception {
		this.mvc.perform(get("/admin"))
			// Ensure we got past Security
			.andExpect(status().isNotFound())
			// Ensure it appears we are authenticated with user
			.andExpect(authenticated().withUsername("user"));
	}

	@Test
	public void requestProtectedUrlWithAnonymous() throws Exception {
		this.mvc.perform(get("/admin").with(anonymous()))
			// Ensure we got past Security
			.andExpect(status().isUnauthorized())
			// Ensure it appears we are authenticated with user
			.andExpect(unauthenticated());
	}

	@Configuration
	@EnableWebSecurity
	@EnableWebMvc
	static class Config {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.requestMatchers("/admin/**").hasRole("ADMIN")
					.anyRequest().authenticated())
				.httpBasic(withDefaults());
			return http.build();
			// @formatter:on
		}

		@Autowired
		void configureGlobal(AuthenticationManagerBuilder auth) throws Exception {
			// @formatter:off
			auth
				.inMemoryAuthentication()
					.withUser("user").password("password").roles("USER");
			// @formatter:on
		}

	}

}
