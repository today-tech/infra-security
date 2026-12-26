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

package infra.security.docs.servlet.configuration.httpsecuritycustomizerbean;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.Customizer;
import infra.security.config.ThrowingCustomizer;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.web.SecurityFilterChain;

import static org.assertj.core.api.Assertions.assertThat;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;

@EnableWebSecurity
@Configuration(proxyBeanMethods = false)
class HttpSecurityCustomizerBeanConfiguration {

	@Bean
	SecurityFilterChain infraSecurity(HttpSecurity http) throws Exception {
		// @formatter:off
		http
			.authorizeHttpRequests((requests) -> requests
				.anyRequest().authenticated()
			);
		return http.build();
		// @formatter:on
	}

	// tag::httpSecurityCustomizer[]
	@Bean
	ThrowingCustomizer<HttpSecurity> httpSecurityCustomizer() {
		// @formatter:off
		return (http) -> http
			.headers((headers) -> headers
				.contentSecurityPolicy((csp) -> csp
					// <1>
					.policyDirectives("object-src 'none'")
				)
			)
			// <2>
			.redirectToHttps(Customizer.withDefaults());
		// @formatter:on
	}
	// end::httpSecurityCustomizer[]

}
