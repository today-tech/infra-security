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

package infra.security.docs.web.authentication.tokenbasedremembermeservices;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.RememberMeAuthenticationProvider;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.web.authentication.RememberMeServices;
import infra.security.web.authentication.rememberme.RememberMeAuthenticationFilter;
import infra.security.web.authentication.rememberme.TokenBasedRememberMeServices;
import infra.web.config.annotation.EnableWebMvc;

/**
 * Demonstrates default algorithm for remember me configuration.
 *
 * @author Ngoc Nhan
 */
@EnableWebMvc
@EnableWebSecurity
@Configuration(proxyBeanMethods = false)
public class DefaultAlgorithmRememberMeServicesConfiguration {

	// tag::snippet[]
	@Bean
	RememberMeServices rememberMeServices(UserDetailsService userDetailsService) {
		return new TokenBasedRememberMeServices("myKey", userDetailsService);
	}

	@Bean
	RememberMeAuthenticationFilter rememberMeFilter(AuthenticationManager authenticationManager,
			TokenBasedRememberMeServices rememberMeServices) {
		return new RememberMeAuthenticationFilter(authenticationManager, rememberMeServices);
	}

	@Bean
	RememberMeAuthenticationProvider rememberMeAuthenticationProvider() {
		return new RememberMeAuthenticationProvider("myKey");
	}
	// end::snippet[]

}
