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

package infra.security.test.web.servlet.request;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.web.mock.MockRequest;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.annotation.web.configuration.WebSecurityCustomizer;
import infra.security.test.web.support.WebTestUtils;
import infra.security.web.SecurityFilterChain;
import infra.security.web.csrf.CookieCsrfTokenRepository;
import infra.security.web.csrf.CsrfTokenRepository;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.context.ApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;

@ExtendWith(InfraExtension.class)
@ContextConfiguration
@WebAppConfiguration
public class SecurityMockMvcRequestCustomizersCsrfDebugFilterTests {

	@Autowired
	private ApplicationContext wac;

	// SEC-3836
	@Test
	public void findCookieCsrfTokenRepository() {
		MockRequest request = post("/").buildRequest(this.wac.getServletContext());
		CsrfTokenRepository csrfTokenRepository = WebTestUtils.getCsrfTokenRepository(request);
		assertThat(csrfTokenRepository).isNotNull();
		assertThat(csrfTokenRepository).isEqualTo(Config.cookieCsrfTokenRepository);
	}

	@Configuration
	@EnableWebSecurity
	static class Config {

		static CsrfTokenRepository cookieCsrfTokenRepository = new CookieCsrfTokenRepository();

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
			http.csrf((csrf) -> csrf.csrfTokenRepository(cookieCsrfTokenRepository));
			return http.build();
		}

		@Bean
		WebSecurityCustomizer webSecurityCustomizer() {
			// Enable the DebugFilter
			return (web) -> web.debug(true);
		}

	}

}
