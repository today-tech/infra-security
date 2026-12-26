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

package infra.security.test.web.servlet.response;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.context.SecurityContextImpl;
import infra.security.web.SecurityFilterChain;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.servlet.setup.MockMvcBuilders;
import infra.context.ApplicationContext;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.securityContext;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static infra.security.test.web.servlet.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;

/**
 * @author Rob Winch
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration
@WebAppConfiguration
public class Gh3409Tests {

	@Autowired
	private ApplicationContext context;

	private MockMvc mockMvc;

	@BeforeEach
	public void setup() {
		// @formatter:off
		this.mockMvc = MockMvcBuilders
			.webAppContextSetup(this.context)
			.apply(infraSecurity())
			.build();
		// @formatter:on
	}

	// gh-3409
	@Test
	public void unauthenticatedAnonymousUser() throws Exception {
		// @formatter:off
		this.mockMvc
			.perform(get("/public/")
			.with(securityContext(new SecurityContextImpl())));
		this.mockMvc
			.perform(get("/public/"))
			.andExpect(unauthenticated());
		// @formatter:on
	}

	@Test
	public void unauthenticatedNullAuthentication() throws Exception {
		// @formatter:off
		this.mockMvc
			.perform(get("/")
			.with(securityContext(new SecurityContextImpl())));
		this.mockMvc
			.perform(get("/"))
			.andExpect(unauthenticated());
		// @formatter:on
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
					.requestMatchers("/public/**").permitAll()
					.anyRequest().authenticated())
				.formLogin(withDefaults())
				.httpBasic(withDefaults());
			return http.build();
			// @formatter:on
		}

	}

}
