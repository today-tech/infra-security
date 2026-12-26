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

package infra.security.test.web.servlet.showcase.login;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.servlet.setup.MockMvcBuilders;
import infra.context.ApplicationContext;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.user;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static infra.security.test.web.servlet.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

@ExtendWith(InfraExtension.class)
@ContextConfiguration(classes = CustomConfigAuthenticationTests.Config.class)
@WebAppConfiguration
public class CustomConfigAuthenticationTests {

	@Autowired
	private ApplicationContext context;

	@Autowired
	private SecurityContextRepository securityContextRepository;

	private MockMvc mvc;

	@BeforeEach
	public void setup() {
		this.mvc = MockMvcBuilders.webAppContextSetup(this.context).apply(infraSecurity()).build();
	}

	@Test
	public void authenticationSuccess() throws Exception {
		this.mvc.perform(formLogin("/authenticate").user("user", "user").password("pass", "password"))
			.andExpect(status().isFound())
			.andExpect(redirectedUrl("/"))
			.andExpect(authenticated().withUsername("user"));
	}

	@Test
	public void withUserSuccess() throws Exception {
		this.mvc.perform(get("/").with(user("user")))
			.andExpect(status().isNotFound())
			.andExpect(authenticated().withUsername("user"));
	}

	@Test
	public void authenticationFailed() throws Exception {
		this.mvc.perform(formLogin("/authenticate").user("user", "notfound").password("pass", "invalid"))
			.andExpect(status().isFound())
			.andExpect(redirectedUrl("/authenticate?error"))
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
					.anyRequest().authenticated())
				.securityContext((context) -> context
					.securityContextRepository(securityContextRepository()))
				.formLogin((login) -> login
					.usernameParameter("user")
					.passwordParameter("pass")
					.loginPage("/authenticate"));
			return http.build();
			// @formatter:on
		}

		// @formatter:off
		@Bean
		UserDetailsService userDetailsService() {
			UserDetails user = User.withDefaultPasswordEncoder().username("user").password("password").roles("USER").build();
			return new InMemoryUserDetailsManager(user);
		}
		// @formatter:on
		@Bean
		SecurityContextRepository securityContextRepository() {
			HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
			repo.setInfraSecurityContextKey("CUSTOM");
			return repo;
		}

	}

}
