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

package infra.security.config.annotation.web.builders;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;

@ExtendWith(InfraTestContextExtension.class)
public class HttpSecurityAuthenticationManagerTests {

	@Autowired
	MockMvc mvc;

	public final InfraTestContext spring = new InfraTestContext(this);

	@Test
	public void authenticationManagerWhenConfiguredThenUsed() throws Exception {
		this.spring.register(AuthenticationManagerConfig.class).autowire();

		given(AuthenticationManagerConfig.AUTHENTICATION_MANAGER.authenticate(any()))
			.willReturn(new TestingAuthenticationToken("user", "test", "ROLE_USER"));

		this.mvc.perform(get("/").with(httpBasic("user", "test")));

		verify(AuthenticationManagerConfig.AUTHENTICATION_MANAGER).authenticate(any());
	}

	@Test
	public void authenticationManagerWhenBuilderAndAuthenticationManagerConfiguredThenBuilderIgnored()
			throws Exception {
		this.spring.register(AuthenticationManagerBuilderConfig.class).autowire();

		given(AuthenticationManagerBuilderConfig.AUTHENTICATION_MANAGER.authenticate(any()))
			.willReturn(new TestingAuthenticationToken("user", "test", "ROLE_USER"));

		this.mvc.perform(get("/").with(httpBasic("user", "test")));

		verify(AuthenticationManagerBuilderConfig.AUTHENTICATION_MANAGER).authenticate(any());
		verifyNoInteractions(AuthenticationManagerBuilderConfig.USER_DETAILS_SERVICE);
	}

	@Configuration
	@EnableWebSecurity
	static class AuthenticationManagerConfig {

		static final AuthenticationManager AUTHENTICATION_MANAGER = mock(AuthenticationManager.class);

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
					.authorizeHttpRequests((authz) -> authz
							.anyRequest().authenticated()
					)
					.httpBasic(withDefaults())
					.authenticationManager(AUTHENTICATION_MANAGER);
			return http.build();
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	static class AuthenticationManagerBuilderConfig {

		static final AuthenticationManager AUTHENTICATION_MANAGER = mock(AuthenticationManager.class);
		static final UserDetailsService USER_DETAILS_SERVICE = mock(UserDetailsService.class);

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
					.authorizeHttpRequests((authz) -> authz
						.anyRequest().authenticated()
					)
					.httpBasic(withDefaults())
					.authenticationManager(AUTHENTICATION_MANAGER);
			// @formatter:on
			return http.build();
		}

		@Bean
		UserDetailsService userDetailsService() {
			return USER_DETAILS_SERVICE;
		}

	}

}
