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

package infra.security.docs.web.addingcustomfilter;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.access.AccessDeniedException;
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
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.user;
import static infra.security.test.web.mock.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static infra.security.test.web.mock.response.SecurityMockMvcResultMatchers.authenticated;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;

@ExtendWith(InfraExtension.class)
@ContextConfiguration(classes = {
		CustomFilterBeforeTests.UserDetailsConfig.class,
		CustomFilterBeforeTests.ApiController.class,
		SecurityConfigBefore.class })
@WebAppConfiguration
public class CustomFilterBeforeTests {

	@Autowired
	private ApplicationContext context;

	private MockMvc mvc;

	@BeforeEach
	void setup() {
		this.mvc = MockMvcBuilders.webAppContextSetup(this.context)
				.defaultRequest(get("/api").with(user("user")))
				.apply(infraSecurity())
				.build();
	}

	@Test
	void tenantFilterWhenHeaderMissingThenAccessDenied() {
		assertThatExceptionOfType(AccessDeniedException.class)
				.isThrownBy(() -> this.mvc.perform(get("/api")).andReturn());
	}

	@Test
	void tenantFilterWhenHeaderPresentThenContinuesFilterChain() throws Exception {
		this.mvc.perform(get("/api").header("X-Tenant-Id", "some-tenant-id"))
					.andExpect(status().isOk())
					.andExpect(authenticated().withUsername("user"));
	}

	@Configuration
	static class UserDetailsConfig {
		@Bean
		UserDetailsService userDetailsService() {
			UserDetails user = User.withDefaultPasswordEncoder()
					.username("user")
					.password("password")
					.roles("USER")
					.build();
			return new InMemoryUserDetailsManager(user);
		}
	}

	@RestController
	static class ApiController {

		@GetMapping("/api")
		String api() {
			return "ok";
		}

	}
}
