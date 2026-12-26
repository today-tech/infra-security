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

package infra.security.docs.reactive.authentication.reactivex509;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.ReactiveAuthenticationManager;
import infra.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import infra.security.config.web.server.ServerHttpSecurity;
import infra.security.core.userdetails.MapReactiveUserDetailsService;
import infra.security.core.userdetails.ReactiveUserDetailsService;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.web.authentication.preauth.x509.SubjectX500PrincipalExtractor;
import infra.security.web.server.SecurityWebFilterChain;
import infra.security.web.server.authentication.ReactivePreAuthenticatedAuthenticationManager;
import infra.web.reactive.config.EnableWebFlux;

/**
 * Demonstrates custom configuration for x509 reactive configuration.
 *
 * @author Rob Winch
 */
@Configuration(proxyBeanMethods = false)
@EnableWebFluxSecurity
@EnableWebFlux
public class CustomX509Configuration {

	// tag::infraSecurity[]
	@Bean
	SecurityWebFilterChain infraSecurity(ServerHttpSecurity http) {
		SubjectX500PrincipalExtractor principalExtractor = new SubjectX500PrincipalExtractor();
		principalExtractor.setExtractPrincipalNameFromEmail(true);

		// @formatter:off
		UserDetails user = User
			.withUsername("luke@monkeymachine")
			.password("password")
			.roles("USER")
			.build();
		// @formatter:on

		ReactiveUserDetailsService users = new MapReactiveUserDetailsService(user);
		ReactiveAuthenticationManager authenticationManager = new ReactivePreAuthenticatedAuthenticationManager(users);

		// @formatter:off
		http
			.x509((x509) -> x509
				.principalExtractor(principalExtractor)
				.authenticationManager(authenticationManager)
			)
			.authorizeExchange((authorize) -> authorize
				.anyExchange().authenticated()
			);
		// @formatter:on
		return http.build();
	}
	// end::infraSecurity[]

}
