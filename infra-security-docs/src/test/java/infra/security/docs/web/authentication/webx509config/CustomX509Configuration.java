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

package infra.security.docs.web.authentication.webx509config;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.DefaultSecurityFilterChain;
import infra.security.web.authentication.preauth.x509.SubjectX500PrincipalExtractor;
import infra.web.config.annotation.EnableWebMvc;

/**
 * Demonstrates custom configuration for x509 reactive configuration.
 *
 * @author Rob Winch
 */
@EnableWebMvc
@EnableWebSecurity
@Configuration(proxyBeanMethods = false)
public class CustomX509Configuration {

	// tag::infraSecurity[]
	@Bean
	DefaultSecurityFilterChain infraSecurity(HttpSecurity http) throws Exception {
		SubjectX500PrincipalExtractor principalExtractor = new SubjectX500PrincipalExtractor();
		principalExtractor.setExtractPrincipalNameFromEmail(true);


		// @formatter:off
		http
			.x509((x509) -> x509
				.x509PrincipalExtractor(principalExtractor)
			)
			.authorizeHttpRequests((exchanges) -> exchanges
				.anyRequest().authenticated()
			);
		// @formatter:on
		return http.build();
	}
	// end::infraSecurity[]

	@Bean
	UserDetailsService userDetailsService() {
		// @formatter:off
		UserDetails user = User
				.withUsername("luke@monkeymachine")
				.password("password")
				.roles("USER")
				.build();
		// @formatter:on

		return new InMemoryUserDetailsManager(user);
	}
}
