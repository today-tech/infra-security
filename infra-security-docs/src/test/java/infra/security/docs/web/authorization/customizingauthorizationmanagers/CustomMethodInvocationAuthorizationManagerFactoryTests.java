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

package infra.security.docs.web.authorization.customizingauthorizationmanagers;

import java.util.Collections;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.http.HttpStatus;
import infra.security.access.AccessDeniedException;
import infra.security.access.prepost.PreAuthorize;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.config.annotation.method.configuration.EnableMethodSecurity;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;
import infra.web.annotation.ExceptionHandler;
import infra.web.annotation.GetMapping;
import infra.web.annotation.ResponseStatus;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.anonymous;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.authentication;
import static infra.security.test.web.mock.response.SecurityMockMvcResultMatchers.authenticated;
import static infra.security.test.web.mock.response.SecurityMockMvcResultMatchers.unauthenticated;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * Tests for {@link CustomMethodInvocationAuthorizationManagerFactory}.
 *
 * @author Steve Riesenberg
 */
@ExtendWith(InfraTestContextExtension.class)
public class CustomMethodInvocationAuthorizationManagerFactoryTests {

	public final InfraTestContext infra = new InfraTestContext(this);

	@Autowired
	MockMvc mockMvc;

	@Test
	void getUserWhenAnonymousThenForbidden() throws Exception {
		this.infra.register(SecurityConfiguration.class, TestController.class).autowire();
		// @formatter:off
		this.mockMvc.perform(get("/user").with(anonymous()))
			.andExpect(status().isForbidden())
			.andExpect(unauthenticated());
		// @formatter:on
	}

	@Test
	void getUserWhenAuthenticatedWithNoRolesThenForbidden() throws Exception {
		this.infra.register(SecurityConfiguration.class, TestController.class).autowire();
		Authentication authentication = new TestingAuthenticationToken("user", "", Collections.emptyList());
		// @formatter:off
		this.mockMvc.perform(get("/user").with(authentication(authentication)))
			.andExpect(status().isForbidden())
			.andExpect(authenticated().withAuthentication(authentication));
		// @formatter:on
	}

	@Test
	void getUserWhenAuthenticatedWithUserRoleThenOk() throws Exception {
		this.infra.register(SecurityConfiguration.class, TestController.class).autowire();
		Authentication authentication = new TestingAuthenticationToken("user", "", "ROLE_USER");
		// @formatter:off
		this.mockMvc.perform(get("/user").with(authentication(authentication)))
			.andExpect(status().isOk())
			.andExpect(authenticated().withAuthentication(authentication));
		// @formatter:on
	}

	@Test
	void getUserWhenAuthenticatedWithAdminRoleThenOk() throws Exception {
		this.infra.register(SecurityConfiguration.class, TestController.class).autowire();
		Authentication authentication = new TestingAuthenticationToken("admin", "", "ROLE_ADMIN");
		// @formatter:off
		this.mockMvc.perform(get("/user").with(authentication(authentication)))
			.andExpect(status().isOk())
			.andExpect(authenticated().withAuthentication(authentication));
		// @formatter:on
	}

	@Test
	void getUserWhenAuthenticatedWithOtherRoleThenForbidden() throws Exception {
		this.infra.register(SecurityConfiguration.class, TestController.class).autowire();
		Authentication authentication = new TestingAuthenticationToken("user", "", "ROLE_OTHER");
		// @formatter:off
		this.mockMvc.perform(get("/user").with(authentication(authentication)))
			.andExpect(status().isForbidden())
			.andExpect(authenticated().withAuthentication(authentication));
		// @formatter:on
	}

	@Test
	void getRolesWhenAuthenticatedWithRole1RoleThenOk() throws Exception {
		this.infra.register(SecurityConfiguration.class, TestController.class).autowire();
		Authentication authentication = new TestingAuthenticationToken("user", "", "ROLE_ROLE1");
		// @formatter:off
		this.mockMvc.perform(get("/roles").with(authentication(authentication)))
			.andExpect(status().isOk())
			.andExpect(authenticated().withAuthentication(authentication));
		// @formatter:on
	}

	@Test
	void getRolesWhenAuthenticatedWithAdminRoleThenOk() throws Exception {
		this.infra.register(SecurityConfiguration.class, TestController.class).autowire();
		Authentication authentication = new TestingAuthenticationToken("admin", "", "ROLE_ADMIN");
		// @formatter:off
		this.mockMvc.perform(get("/roles").with(authentication(authentication)))
			.andExpect(status().isOk())
			.andExpect(authenticated().withAuthentication(authentication));
		// @formatter:on
	}

	@Test
	void getRolesWhenAuthenticatedWithOtherRoleThenForbidden() throws Exception {
		this.infra.register(SecurityConfiguration.class, TestController.class).autowire();
		Authentication authentication = new TestingAuthenticationToken("user", "", "ROLE_OTHER");
		// @formatter:off
		this.mockMvc.perform(get("/roles").with(authentication(authentication)))
			.andExpect(status().isForbidden())
			.andExpect(authenticated().withAuthentication(authentication));
		// @formatter:on
	}

	@EnableWebMvc
	@EnableWebSecurity
	@EnableMethodSecurity
	@Configuration
	static class SecurityConfiguration {

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().authenticated()
				);
			// @formatter:on
			return http.build();
		}

		@Bean
		CustomMethodInvocationAuthorizationManagerFactory customMethodInvocationAuthorizationManagerFactory() {
			return new CustomMethodInvocationAuthorizationManagerFactory();
		}

	}

	@RestController
	static class TestController {

		@ExceptionHandler(AccessDeniedException.class)
		@ResponseStatus(HttpStatus.FORBIDDEN)
		void accessDenied() {
		}

		@GetMapping("/user")
		@ResponseStatus(HttpStatus.OK)
		@PreAuthorize("hasRole('USER')")
		void user() {
		}

		@GetMapping("/roles")
		@ResponseStatus(HttpStatus.OK)
		@PreAuthorize("hasAnyRole('ROLE1', 'ROLE2')")
		void roles() {
		}

	}

}
