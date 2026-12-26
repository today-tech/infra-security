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

package infra.security.docs.servlet.authentication.validduration;

import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.docs.servlet.authentication.servletx509config.CustomX509Configuration;
import infra.security.test.context.support.WithSecurityContextTestExecutionListener;
import infra.test.context.TestExecutionListeners;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockRequestCustomizer;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.authentication;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrlPattern;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * Tests {@link CustomX509Configuration}.
 *
 * @author Rob Winch
 */
@ExtendWith({ InfraExtension.class, InfraTestContextExtension.class })
@TestExecutionListeners(WithSecurityContextTestExecutionListener.class)
public class ValidDurationConfigurationTests {

	public final InfraTestContext spring = new InfraTestContext(this);

	@Autowired
	MockMvc mockMvc;

	@Test
	void adminWhenExpiredThenRequired() throws Exception {
		this.spring.register(
				ValidDurationConfiguration.class, Http200Controller.class).autowire();
		// @formatter:off
		this.mockMvc.perform(get("/admin/").with(admin(Duration.ofMinutes(31))))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrlPattern("/login?*"));
		// @formatter:on
	}

	@Test
	void adminWhenNotExpiredThenOk() throws Exception {
		this.spring.register(
				ValidDurationConfiguration.class, Http200Controller.class).autowire();
		// @formatter:off
		this.mockMvc.perform(get("/admin/").with(admin(Duration.ofMinutes(29))))
				.andExpect(status().isOk());
		// @formatter:on
	}

	@Test
	void settingsWhenExpiredThenRequired() throws Exception {
		this.spring.register(
				ValidDurationConfiguration.class, Http200Controller.class).autowire();
		// @formatter:off
		this.mockMvc.perform(get("/user/settings").with(user(Duration.ofMinutes(61))))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrlPattern("/login?*"));
		// @formatter:on
	}

	@Test
	void settingsWhenNotExpiredThenOk() throws Exception {
		this.spring.register(
				ValidDurationConfiguration.class, Http200Controller.class).autowire();
		// @formatter:off
		this.mockMvc.perform(get("/user/settings").with(user(Duration.ofMinutes(59))))
				.andExpect(status().isOk());
		// @formatter:on
	}

	private static MockRequestCustomizer admin(Duration sinceAuthn) {
		return authn("admin", sinceAuthn);
	}

	private static MockRequestCustomizer user(Duration sinceAuthn) {
		return authn("user", sinceAuthn);
	}

	private static MockRequestCustomizer authn(String username, Duration sinceAuthn) {
		Instant issuedAt = Instant.now().minus(sinceAuthn);
		FactorGrantedAuthority factor = FactorGrantedAuthority
				.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
				.issuedAt(issuedAt)
				.build();
		String role = username.toUpperCase();
		TestingAuthenticationToken authn = new TestingAuthenticationToken(username, "",
				factor, new SimpleGrantedAuthority("ROLE_" + role));
		return authentication(authn);
	}

	@RestController
	static class Http200Controller {
		@GetMapping("/**")
		String ok() {
			return "ok";
		}
	}
}
