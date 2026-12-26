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

package infra.security.test.web.servlet.request;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.test.context.support.WithMockUser;
import infra.security.web.SecurityFilterChain;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.servlet.setup.MockMvcBuilders;
import infra.context.ApplicationContext;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.user;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static infra.security.test.web.servlet.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * @author Rob Winch
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration
@WebAppConfiguration
public class Sec2935Tests {

	@Autowired
	ApplicationContext context;

	MockMvc mvc;

	@BeforeEach
	public void setup() {
		this.mvc = MockMvcBuilders.webAppContextSetup(this.context).apply(infraSecurity()).build();
	}

	// SEC-2935
	@Test
	public void postProcessorUserNoUser() throws Exception {
		this.mvc.perform(get("/admin/abc").with(user("user").roles("ADMIN", "USER")))
			.andExpect(status().isNotFound())
			.andExpect(authenticated().withUsername("user"));
		this.mvc.perform(get("/admin/abc")).andExpect(status().isUnauthorized()).andExpect(unauthenticated());
	}

	@Test
	public void postProcessorUserOtherUser() throws Exception {
		this.mvc.perform(get("/admin/abc").with(user("user1").roles("ADMIN", "USER")))
			.andExpect(status().isNotFound())
			.andExpect(authenticated().withUsername("user1"));
		this.mvc.perform(get("/admin/abc").with(user("user2").roles("USER")))
			.andExpect(status().isForbidden())
			.andExpect(authenticated().withUsername("user2"));
	}

	@WithMockUser
	@Test
	public void postProcessorUserWithMockUser() throws Exception {
		this.mvc.perform(get("/admin/abc").with(user("user1").roles("ADMIN", "USER")))
			.andExpect(status().isNotFound())
			.andExpect(authenticated().withUsername("user1"));
		this.mvc.perform(get("/admin/abc"))
			.andExpect(status().isForbidden())
			.andExpect(authenticated().withUsername("user"));
	}

	// SEC-2941
	@Test
	public void defaultRequest() throws Exception {
		this.mvc = MockMvcBuilders.webAppContextSetup(this.context)
			.apply(infraSecurity())
			.defaultRequest(get("/").with(user("default")))
			.build();
		this.mvc.perform(get("/admin/abc").with(user("user1").roles("ADMIN", "USER")))
			.andExpect(status().isNotFound())
			.andExpect(authenticated().withUsername("user1"));
		this.mvc.perform(get("/admin/abc"))
			.andExpect(status().isForbidden())
			.andExpect(authenticated().withUsername("default"));
	}

	@Disabled
	@WithMockUser
	@Test
	public void defaultRequestOverridesWithMockUser() throws Exception {
		this.mvc = MockMvcBuilders.webAppContextSetup(this.context)
			.apply(infraSecurity())
			.defaultRequest(get("/").with(user("default")))
			.build();
		this.mvc.perform(get("/admin/abc").with(user("user1").roles("ADMIN", "USER")))
			.andExpect(status().isNotFound())
			.andExpect(authenticated().withUsername("user1"));
		this.mvc.perform(get("/admin/abc"))
			.andExpect(status().isForbidden())
			.andExpect(authenticated().withUsername("default"));
	}

	@EnableWebSecurity
	@Configuration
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
			auth.inMemoryAuthentication();
		}

	}

}
