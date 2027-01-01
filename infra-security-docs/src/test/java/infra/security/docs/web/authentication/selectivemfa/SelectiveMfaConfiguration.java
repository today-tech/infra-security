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

package infra.security.docs.web.authentication.selectivemfa;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authorization.AuthorizationManagerFactories;

import infra.security.config.Customizer;
import infra.security.config.annotation.authorization.EnableMultiFactorAuthentication;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.ott.OneTimeTokenGenerationSuccessHandler;
import infra.security.web.authentication.ott.RedirectOneTimeTokenGenerationSuccessHandler;

@EnableWebSecurity
// tag::enable-mfa[]
@EnableMultiFactorAuthentication(authorities = {})
// end::enable-mfa[]
@Configuration(proxyBeanMethods = false)
class SelectiveMfaConfiguration {

	// tag::httpSecurity[]
	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
		// @formatter:off
		// <1>
		var mfa = AuthorizationManagerFactories.multiFactor()
			.requireFactors(
				FactorGrantedAuthority.PASSWORD_AUTHORITY,
				FactorGrantedAuthority.OTT_AUTHORITY
			)
			.build();
		http
			.authorizeHttpRequests((authorize) -> authorize
				// <2>
				.requestMatchers("/admin/**").access(mfa.hasRole("ADMIN"))
				// <3>
				.requestMatchers("/user/settings/**").access(mfa.authenticated())
				// <4>
				.anyRequest().authenticated()
			)
			// <5>
			.formLogin(Customizer.withDefaults())
			.oneTimeTokenLogin(Customizer.withDefaults());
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

	@Bean
	OneTimeTokenGenerationSuccessHandler tokenGenerationSuccessHandler() {
		return new RedirectOneTimeTokenGenerationSuccessHandler("/ott/sent");
	}
}
