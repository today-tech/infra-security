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

package infra.security.docs.web.authentication.validduration;

import java.time.Duration;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authorization.AuthorizationManagerFactories;

import infra.security.config.Customizer;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;

import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;

@EnableWebSecurity
@Configuration(proxyBeanMethods = false)
class ValidDurationConfiguration {

	// tag::httpSecurity[]
	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
		// @formatter:off
		// <1>
		var passwordIn30m = AuthorizationManagerFactories.multiFactor()
			.requireFactor( (factor) -> factor
				.passwordAuthority()
				.validDuration(Duration.ofMinutes(30))
			)
			.build();
		// <2>
		var passwordInHour = AuthorizationManagerFactories.multiFactor()
			.requireFactor( (factor) -> factor
				.passwordAuthority()
				.validDuration(Duration.ofHours(1))
			)
			.build();
		http
			.authorizeHttpRequests((authorize) -> authorize
				// <3>
				.requestMatchers("/admin/**").access(passwordIn30m.hasRole("ADMIN"))
				// <4>
				.requestMatchers("/user/settings/**").access(passwordInHour.authenticated())
				// <5>
				.anyRequest().authenticated()
			)
			// <6>
			.formLogin(Customizer.withDefaults());
		// @formatter:on
		return http.build();
	}
	// end::httpSecurity[]

	@Bean
	UserDetailsService userDetailsService() {
		return new InMemoryUserDetailsManager(
				User.withDefaultPasswordEncoder()
						.username("user")
						.password("password")
						.authorities("app")
						.build()
		);
	}
}
