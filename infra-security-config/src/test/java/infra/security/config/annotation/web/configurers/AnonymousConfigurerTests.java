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

import infra.web.ServerHttpExchange;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.SecurityContextChangedListenerConfig;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.core.context.SecurityContextChangedListener;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.AnonymousAuthenticationFilter;
import infra.test.web.mock.MockMvc;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static infra.security.config.Customizer.withDefaults;
import static infra.security.config.annotation.SecurityContextChangedListenerArgumentMatchers.setAuthentication;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class AnonymousConfigurerTests {

	public final InfraTestContext spring = new InfraTestContext(this);

	@Autowired
	private MockMvc mockMvc;

	@Test
	public void requestWhenAnonymousTwiceInvokedThenDoesNotOverride() throws Exception {
		this.spring.register(InvokeTwiceDoesNotOverride.class, PrincipalController.class).autowire();
		this.mockMvc.perform(get("/")).andExpect(content().string("principal"));
	}

	@Test
	public void requestWhenAnonymousPrincipalInLambdaThenPrincipalUsed() throws Exception {
		this.spring.register(AnonymousPrincipalInLambdaConfig.class, PrincipalController.class).autowire();
		this.mockMvc.perform(get("/")).andExpect(content().string("principal"));
	}

	@Test
	public void requestWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
		this.spring
			.register(AnonymousPrincipalInLambdaConfig.class, SecurityContextChangedListenerConfig.class,
					PrincipalController.class)
			.autowire();
		this.mockMvc.perform(get("/")).andExpect(content().string("principal"));
		SecurityContextChangedListener listener = this.spring.getContext()
			.getBean(SecurityContextChangedListener.class);
		verify(listener).securityContextChanged(setAuthentication(AnonymousAuthenticationToken.class));
	}

	@Test
	public void requestWhenAnonymousDisabledInLambdaThenRespondsWithForbidden() throws Exception {
		this.spring.register(AnonymousDisabledInLambdaConfig.class, PrincipalController.class).autowire();
		this.mockMvc.perform(get("/")).andExpect(status().isForbidden());
	}

	@Test
	public void requestWhenAnonymousWithDefaultsInLambdaThenRespondsWithOk() throws Exception {
		this.spring.register(AnonymousWithDefaultsInLambdaConfig.class, PrincipalController.class).autowire();
		this.mockMvc.perform(get("/")).andExpect(status().isOk());
	}

	// gh-14941
	@Test
	public void shouldReturnMyCustomAnonymousConfig() throws Exception {
		this.spring.register(AnonymousInCustomConfigurer.class, PrincipalController.class).autowire();
		this.mockMvc.perform(get("/")).andExpect(status().isOk()).andExpect(content().string("myAnonymousUser"));
	}

	@Test
	public void anonymousAuthenticationWhenUsingAuthenticationDetailsSourceRefThenMatchesNamespace() throws Exception {
		this.spring.register(AuthenticationDetailsSourceAnonymousConfig.class).autowire();
		AuthenticationDetailsSource<ServerHttpExchange, ?> source = this.spring.getContext()
			.getBean(AuthenticationDetailsSource.class);
		this.mockMvc.perform(get("/"));
		verify(source).buildDetails(any(ServerHttpExchange.class));
	}

	@Configuration
	@EnableWebSecurity
	@EnableWebMvc
	static class AuthenticationDetailsSourceAnonymousConfig {

		AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource = mock(
				AuthenticationDetailsSource.class);

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			return http.anonymous((anonymous) -> anonymous
				.withObjectPostProcessor(new ObjectPostProcessor<AnonymousAuthenticationFilter>() {

					@Override
					public <O extends AnonymousAuthenticationFilter> O postProcess(O object) {
						object.setAuthenticationDetailsSource(
								AuthenticationDetailsSourceAnonymousConfig.this.authenticationDetailsSource);
						return object;
					}

				})).build();
		}

		@Bean
		AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource() {
			return this.authenticationDetailsSource;
		}

	}

	@Configuration
	@EnableWebSecurity
	@EnableWebMvc
	static class InvokeTwiceDoesNotOverride {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.anonymous((anonymous) -> anonymous
					.key("key")
					.principal("principal"))
				.anonymous(withDefaults());
			return http.build();
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	@EnableWebMvc
	static class AnonymousPrincipalInLambdaConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.anonymous((anonymous) -> anonymous
						.principal("principal")
				);
			return http.build();
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	static class AnonymousDisabledInLambdaConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize.anyRequest().anonymous())
				.anonymous(AbstractHttpConfigurer::disable);
			// @formatter:on
			return http.build();
		}

		@Bean
		UserDetailsService userDetailsService() {
			return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
		}

	}

	@Configuration
	@EnableWebSecurity
	static class AnonymousWithDefaultsInLambdaConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().permitAll()
				)
				.anonymous(withDefaults());
			// @formatter:on
			return http.build();
		}

		@Bean
		UserDetailsService userDetailsService() {
			return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
		}

	}

	@Configuration
	@EnableWebMvc
	@EnableWebSecurity
	static class AnonymousInCustomConfigurer {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize.anyRequest().permitAll())
				.with(new CustomDsl(), withDefaults());
			// @formatter:on
			return http.build();
		}

		static class CustomDsl extends AbstractHttpConfigurer<CustomDsl, HttpSecurity> {

			@Override
			public void init(HttpSecurity http) {
				http.anonymous((anonymous) -> anonymous.principal("myAnonymousUser"));
			}

		}

	}

	@RestController
	static class PrincipalController {

		@GetMapping("/")
		String principal(@AuthenticationPrincipal String principal) {
			return principal;
		}

	}

}
