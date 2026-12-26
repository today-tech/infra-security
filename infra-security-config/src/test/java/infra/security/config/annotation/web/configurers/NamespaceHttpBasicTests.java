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
import org.apache.http.HttpHeaders;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.AuthenticationEntryPoint;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockHttpRequestBuilder;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.header;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * Tests to verify that all the functionality of &lt;http-basic&gt; attributes is present
 *
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class NamespaceHttpBasicTests {

	public final InfraTestContext spring = new InfraTestContext(this);

	@Autowired
	MockMvc mvc;

	/**
	 * http/http-basic equivalent
	 */
	@Test
	public void basicAuthenticationWhenUsingDefaultsThenMatchesNamespace() throws Exception {
		this.spring.register(HttpBasicConfig.class, UserConfig.class).autowire();
		this.mvc.perform(get("/")).andExpect(status().isUnauthorized());
		MockHttpRequestBuilder requestWithInvalidPassword = get("/").with(httpBasic("user", "invalid"));
		// @formatter:off
		this.mvc.perform(requestWithInvalidPassword)
				.andExpect(status().isUnauthorized())
				.andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"Realm\", charset=\"UTF-8\""));
		// @formatter:on
		MockHttpRequestBuilder requestWithValidPassword = get("/").with(httpBasic("user", "password"));
		this.mvc.perform(requestWithValidPassword).andExpect(status().isNotFound());
	}

	@Test
	public void basicAuthenticationWhenUsingDefaultsInLambdaThenMatchesNamespace() throws Exception {
		this.spring.register(HttpBasicLambdaConfig.class, UserConfig.class).autowire();
		this.mvc.perform(get("/")).andExpect(status().isUnauthorized());
		MockHttpRequestBuilder requestWithInvalidPassword = get("/").with(httpBasic("user", "invalid"));
		// @formatter:off
		this.mvc.perform(requestWithInvalidPassword)
				.andExpect(status().isUnauthorized())
				.andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"Realm\", charset=\"UTF-8\""));
		// @formatter:on
		MockHttpRequestBuilder requestWithValidPassword = get("/").with(httpBasic("user", "password"));
		this.mvc.perform(requestWithValidPassword).andExpect(status().isNotFound());
	}

	/**
	 * http@realm equivalent
	 */
	@Test
	public void basicAuthenticationWhenUsingCustomRealmThenMatchesNamespace() throws Exception {
		this.spring.register(CustomHttpBasicConfig.class, UserConfig.class).autowire();
		MockHttpRequestBuilder requestWithInvalidPassword = get("/").with(httpBasic("user", "invalid"));
		// @formatter:off
		this.mvc.perform(requestWithInvalidPassword)
				.andExpect(status().isUnauthorized())
				.andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"Custom Realm\", charset=\"UTF-8\""));
		// @formatter:on
	}

	@Test
	public void basicAuthenticationWhenUsingCustomRealmInLambdaThenMatchesNamespace() throws Exception {
		this.spring.register(CustomHttpBasicLambdaConfig.class, UserConfig.class).autowire();
		MockHttpRequestBuilder requestWithInvalidPassword = get("/").with(httpBasic("user", "invalid"));
		// @formatter:off
		this.mvc.perform(requestWithInvalidPassword)
				.andExpect(status().isUnauthorized())
				.andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"Custom Realm\", charset=\"UTF-8\""));
		// @formatter:on
	}

	/**
	 * http/http-basic@authentication-details-source-ref equivalent
	 */
	@Test
	public void basicAuthenticationWhenUsingAuthenticationDetailsSourceRefThenMatchesNamespace() throws Exception {
		this.spring.register(AuthenticationDetailsSourceHttpBasicConfig.class, UserConfig.class).autowire();
		AuthenticationDetailsSource<ServerHttpExchange, ?> source = this.spring.getContext()
			.getBean(AuthenticationDetailsSource.class);
		this.mvc.perform(get("/").with(httpBasic("user", "password")));
		verify(source).buildDetails(any(ServerHttpExchange.class));
	}

	@Test
	public void basicAuthenticationWhenUsingAuthenticationDetailsSourceRefInLambdaThenMatchesNamespace()
			throws Exception {
		this.spring.register(AuthenticationDetailsSourceHttpBasicLambdaConfig.class, UserConfig.class).autowire();
		AuthenticationDetailsSource<ServerHttpExchange, ?> source = this.spring.getContext()
			.getBean(AuthenticationDetailsSource.class);
		this.mvc.perform(get("/").with(httpBasic("user", "password")));
		verify(source).buildDetails(any(ServerHttpExchange.class));
	}

	/**
	 * http/http-basic@entry-point-ref
	 */
	@Test
	public void basicAuthenticationWhenUsingEntryPointRefThenMatchesNamespace() throws Exception {
		this.spring.register(EntryPointRefHttpBasicConfig.class, UserConfig.class).autowire();
		this.mvc.perform(get("/")).andExpect(status().is(999));
		this.mvc.perform(get("/").with(httpBasic("user", "invalid"))).andExpect(status().is(999));
		this.mvc.perform(get("/").with(httpBasic("user", "password"))).andExpect(status().isNotFound());
	}

	@Test
	public void basicAuthenticationWhenUsingEntryPointRefInLambdaThenMatchesNamespace() throws Exception {
		this.spring.register(EntryPointRefHttpBasicLambdaConfig.class, UserConfig.class).autowire();
		this.mvc.perform(get("/")).andExpect(status().is(999));
		this.mvc.perform(get("/").with(httpBasic("user", "invalid"))).andExpect(status().is(999));
		this.mvc.perform(get("/").with(httpBasic("user", "password"))).andExpect(status().isNotFound());
	}

	@Configuration
	static class UserConfig {

		@Bean
		UserDetailsService userDetailsService() {
			return new InMemoryUserDetailsManager(
			// @formatter:off
				User.withDefaultPasswordEncoder()
					.username("user")
					.password("password")
					.roles("USER")
					.build()
				// @formatter:on
			);
		}

	}

	@Configuration
	@EnableWebSecurity
	static class HttpBasicConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.httpBasic(withDefaults());
			return http.build();
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	static class HttpBasicLambdaConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasRole("USER")
				)
				.httpBasic(withDefaults());
			return http.build();
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	static class CustomHttpBasicConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.httpBasic((basic) -> basic.realmName("Custom Realm"));
			return http.build();
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	static class CustomHttpBasicLambdaConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasRole("USER")
				)
				.httpBasic((httpBasicConfig) -> httpBasicConfig.realmName("Custom Realm"));
			return http.build();
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	static class AuthenticationDetailsSourceHttpBasicConfig {

		AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource = mock(
				AuthenticationDetailsSource.class);

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.httpBasic((basic) -> basic
					.authenticationDetailsSource(this.authenticationDetailsSource));
			return http.build();
			// @formatter:on
		}

		@Bean
		AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource() {
			return this.authenticationDetailsSource;
		}

	}

	@Configuration
	@EnableWebSecurity
	static class AuthenticationDetailsSourceHttpBasicLambdaConfig {

		AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource = mock(
				AuthenticationDetailsSource.class);

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.httpBasic((httpBasicConfig) -> httpBasicConfig.authenticationDetailsSource(this.authenticationDetailsSource));
			return http.build();
			// @formatter:on
		}

		@Bean
		AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource() {
			return this.authenticationDetailsSource;
		}

	}

	@Configuration
	@EnableWebSecurity
	static class EntryPointRefHttpBasicConfig {

		AuthenticationEntryPoint authenticationEntryPoint = (request, ex) -> request.setStatus(999);

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.httpBasic((basic) -> basic
					.authenticationEntryPoint(this.authenticationEntryPoint));
			return http.build();
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	static class EntryPointRefHttpBasicLambdaConfig {

		AuthenticationEntryPoint authenticationEntryPoint = (request, ex) -> request.setStatus(999);

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasRole("USER")
				)
				.httpBasic((httpBasicConfig) -> httpBasicConfig.authenticationEntryPoint(this.authenticationEntryPoint));
			return http.build();
			// @formatter:on
		}

	}

}
