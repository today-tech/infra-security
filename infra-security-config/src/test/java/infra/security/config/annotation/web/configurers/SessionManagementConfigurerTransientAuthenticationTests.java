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

import java.util.Collection;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.authentication.AuthenticationProvider;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.http.SessionCreationPolicy;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.GrantedAuthority;
import infra.security.core.Transient;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;

/**
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class SessionManagementConfigurerTransientAuthenticationTests {

	@Autowired
	MockMvc mvc;

	public final InfraTestContext spring = new InfraTestContext(this);

	@Test
	public void postWhenTransientAuthenticationThenNoSessionCreated() throws Exception {
		this.spring.register(WithTransientAuthenticationConfig.class).autowire();
		MvcResult result = this.mvc.perform(post("/login")).andReturn();
		assertThat(result.getRequest().getSession(false)).isNull();
	}

	@Test
	public void postWhenTransientAuthenticationThenAlwaysSessionOverrides() throws Exception {
		this.spring.register(AlwaysCreateSessionConfig.class).autowire();
		MvcResult result = this.mvc.perform(post("/login")).andReturn();
		assertThat(result.getRequest().getSession(false)).isNotNull();
	}

	@Configuration
	@EnableWebSecurity
	static class WithTransientAuthenticationConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.csrf((csrf) -> csrf.disable())
				.authenticationProvider(new TransientAuthenticationProvider());
			// @formatter:on
			return http.build();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class AlwaysCreateSessionConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.sessionManagement((management) -> management.sessionCreationPolicy(SessionCreationPolicy.ALWAYS));
			return http.build();
			// @formatter:on
		}

	}

	static class TransientAuthenticationProvider implements AuthenticationProvider {

		@Override
		public Authentication authenticate(Authentication authentication) throws AuthenticationException {
			return new SomeTransientAuthentication();
		}

		@Override
		public boolean supports(Class<?> authentication) {
			return true;
		}

	}

	@Transient
	static class SomeTransientAuthentication extends AbstractAuthenticationToken {

		SomeTransientAuthentication() {
			super((Collection<? extends GrantedAuthority>) null);
		}

		@Override
		public Object getCredentials() {
			return null;
		}

		@Override
		public Object getPrincipal() {
			return null;
		}

	}

}
