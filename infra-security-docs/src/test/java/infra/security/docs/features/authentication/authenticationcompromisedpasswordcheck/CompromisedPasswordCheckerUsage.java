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

package infra.security.docs.features.authentication.authenticationcompromisedpasswordcheck;

import jakarta.servlet.ServletException;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockResponse;
import java.io.IOException;
import infra.context.annotation.Bean;
import infra.security.authentication.password.CompromisedPasswordChecker;
import infra.security.authentication.password.CompromisedPasswordException;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.core.AuthenticationException;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.RedirectStrategy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import infra.security.web.authentication.password.HaveIBeenPwnedRestApiPasswordChecker;

public class CompromisedPasswordCheckerUsage {
	// tag::configuration[]
	@Bean
	public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
		http
			.authorizeHttpRequests(authorize -> authorize
				.anyRequest().authenticated()
			)
			.formLogin((login) -> login
				.failureHandler(new CompromisedPasswordAuthenticationFailureHandler())
			);
		return http.build();
	}

	@Bean
	public CompromisedPasswordChecker compromisedPasswordChecker() {
		return new HaveIBeenPwnedRestApiPasswordChecker();
	}

	static class CompromisedPasswordAuthenticationFailureHandler implements AuthenticationFailureHandler {

		private final SimpleUrlAuthenticationFailureHandler defaultFailureHandler = new SimpleUrlAuthenticationFailureHandler(
				"/login?error");

		private final RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();

		@Override
		public void onAuthenticationFailure(ServerHttpExchange request,
				AuthenticationException exception) throws Exception {
			if (exception instanceof CompromisedPasswordException) {
				this.redirectStrategy.sendRedirect(request, response, "/reset-password");
				return;
			}
			this.defaultFailureHandler.onAuthenticationFailure(request,  exception);
		}

	}
	// end::configuration[]
}
