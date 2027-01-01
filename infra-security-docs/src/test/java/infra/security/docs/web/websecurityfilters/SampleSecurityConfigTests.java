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

package infra.security.docs.web.websecurityfilters;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.context.ApplicationContext;

import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.security.test.web.mock.response.SecurityMockMvcResultMatchers.authenticated;
import static infra.security.test.web.mock.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

@ExtendWith(InfraExtension.class)
@ContextConfiguration(classes = { SampleSecurityConfigTests.UserDetailsConfig.class, SecurityConfig.class })
@WebAppConfiguration
public class SampleSecurityConfigTests {

	@Autowired
	private ApplicationContext context;

	private MockMvc mvc;

	@BeforeEach
	public void setup() {
		this.mvc = MockMvcBuilders.webAppContextSetup(this.context)
				.apply(infraSecurity())
				.build();
	}

	@Test
	void testGet() throws Exception {
		this.mvc.perform(get("/api")
						.with(httpBasic("user", "password")))
				// Security check was successful
				.andExpect(status().isNotFound())
				.andExpect(authenticated().withUsername("user"));
	}

	@Test
	void testUnauthenticated() throws Exception {
		this.mvc.perform(get("/api"))
				// Security check was successful
				.andExpect(status().isUnauthorized());
	}

	@Test
	void testCsrf() throws Exception {
		this.mvc.perform(post("/api")
				.with(csrf())
				.with(httpBasic("user", "password"))
		).andExpect(status().isNotFound());
	}

	@Configuration
	static class UserDetailsConfig {
		@Bean
		UserDetailsService userDetailsService() {
			UserDetails user = User.withDefaultPasswordEncoder()
					.username("user")
					.password("password")
					.build();
			return new InMemoryUserDetailsManager(user);
		}
	}
}
