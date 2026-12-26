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

import java.security.Principal;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.expression.ExpressionParser;
import infra.expression.spel.standard.SpelExpressionParser;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.test.context.annotation.SecurityTestExecutionListeners;
import infra.security.test.context.support.WithMockUser;
import infra.security.web.SecurityFilterChain;
import infra.security.web.access.expression.DefaultHttpSecurityExpressionHandler;
import infra.security.web.access.expression.WebExpressionAuthorizationManager;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.web.mock.MockMvc;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;

import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;

/**
 * Tests to verify that all the functionality of &lt;expression-handler&gt; attributes is
 * present
 *
 * @author Rob Winch
 * @author Josh Cummings
 *
 */
@ExtendWith({ InfraExtension.class, InfraTestContextExtension.class })
@SecurityTestExecutionListeners
public class NamespaceHttpExpressionHandlerTests {

	public final InfraTestContext spring = new InfraTestContext(this);

	@Autowired
	MockMvc mvc;

	@Test
	@WithMockUser
	public void getWhenHasCustomExpressionHandlerThenMatchesNamespace() throws Exception {
		this.spring.register(ExpressionHandlerController.class, ExpressionHandlerConfig.class).autowire();
		this.mvc.perform(get("/whoami")).andExpect(content().string("user"));
		verifyBean("expressionParser", ExpressionParser.class).parseExpression("hasRole('USER')");
	}

	private <T> T verifyBean(String beanName, Class<T> beanClass) {
		return verify(this.spring.getContext().getBean(beanName, beanClass));
	}

	@Configuration
	@EnableWebMvc
	@EnableWebSecurity
	static class ExpressionHandlerConfig {

		@Bean
		UserDetailsService userDetailsService() {
			UserDetails user = User.withDefaultPasswordEncoder()
				.username("rod")
				.password("password")
				.roles("USER", "ADMIN")
				.build();
			return new InMemoryUserDetailsManager(user);
		}

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http, WebExpressionAuthorizationManager.Builder authz)
				throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().access(authz.expression("hasRole('USER')"))
				);
			// @formatter:on
			return http.build();
		}

		@Bean
		WebExpressionAuthorizationManager.Builder expressions(DefaultHttpSecurityExpressionHandler expressionHandler) {
			return WebExpressionAuthorizationManager.withExpressionHandler(expressionHandler);
		}

		@Bean
		DefaultHttpSecurityExpressionHandler expressionHandler(ExpressionParser expressionParser) {
			DefaultHttpSecurityExpressionHandler expressionHandler = new DefaultHttpSecurityExpressionHandler();
			expressionHandler.setExpressionParser(expressionParser);
			return expressionHandler;
		}

		@Bean
		ExpressionParser expressionParser() {
			return spy(new SpelExpressionParser());
		}

	}

	@RestController
	private static class ExpressionHandlerController {

		@GetMapping("/whoami")
		String whoami(Principal user) {
			return user.getName();
		}

	}

}
