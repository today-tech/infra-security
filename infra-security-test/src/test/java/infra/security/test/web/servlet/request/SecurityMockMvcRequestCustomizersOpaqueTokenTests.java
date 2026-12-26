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

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.GrantedAuthority;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import infra.security.oauth2.core.TestOAuth2AuthenticatedPrincipals;
import infra.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import infra.security.web.SecurityFilterChain;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.servlet.setup.MockMvcBuilders;
import infra.web.annotation.GetMapping;
import infra.web.annotation.PathVariable;
import infra.web.annotation.RestController;
import infra.context.ApplicationContext;
import infra.web.config.annotation.EnableWebMvc;

import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.opaqueToken;
import static infra.security.test.web.servlet.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * Tests for {@link SecurityMockMvcRequestCustomizers#opaqueToken()}
 *
 * @author Josh Cummings
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration
@WebAppConfiguration
public class SecurityMockMvcRequestCustomizersOpaqueTokenTests {

	@Autowired
	ApplicationContext context;

	MockMvc mvc;

	@BeforeEach
	public void setup() {
		// @formatter:off
		this.mvc = MockMvcBuilders
			.webAppContextSetup(this.context)
			.apply(infraSecurity())
			.build();
		// @formatter:on
	}

	@Test
	public void opaqueTokenWhenUsingDefaultsThenProducesDefaultAuthentication() throws Exception {
		this.mvc.perform(get("/name").with(opaqueToken())).andExpect(content().string("user"));
		this.mvc.perform(get("/admin/scopes").with(opaqueToken())).andExpect(status().isForbidden());
	}

	@Test
	public void opaqueTokenWhenAttributeSpecifiedThenUserHasAttribute() throws Exception {
		this.mvc
			.perform(get("/opaque-token/iss")
				.with(opaqueToken().attributes((a) -> a.put("iss", "https://idp.example.org"))))
			.andExpect(content().string("https://idp.example.org"));
	}

	@Test
	public void opaqueTokenWhenPrincipalSpecifiedThenAuthenticationHasPrincipal() throws Exception {
		Collection authorities = Collections.singleton(new SimpleGrantedAuthority("SCOPE_read"));
		OAuth2AuthenticatedPrincipal principal = mock(OAuth2AuthenticatedPrincipal.class);
		given(principal.getName()).willReturn("ben");
		given(principal.getAuthorities()).willReturn(authorities);
		this.mvc.perform(get("/name").with(opaqueToken().principal(principal))).andExpect(content().string("ben"));
	}

	// gh-7800
	@Test
	public void opaqueTokenWhenPrincipalSpecifiedThenLastCalledTakesPrecedence() throws Exception {
		OAuth2AuthenticatedPrincipal principal = TestOAuth2AuthenticatedPrincipals
			.active((a) -> a.put("scope", "user"));
		this.mvc
			.perform(get("/opaque-token/sub")
				.with(opaqueToken().attributes((a) -> a.put("sub", "foo")).principal(principal)))
			.andExpect(status().isOk())
			.andExpect(content().string((String) principal.getAttribute("sub")));
		this.mvc
			.perform(get("/opaque-token/sub")
				.with(opaqueToken().principal(principal).attributes((a) -> a.put("sub", "bar"))))
			.andExpect(content().string("bar"));
	}

	@Configuration
	@EnableWebSecurity
	@EnableWebMvc
	static class OAuth2LoginConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.requestMatchers("/admin/**").hasAuthority("SCOPE_admin")
					.anyRequest().hasAuthority("SCOPE_read"))
				.oauth2ResourceServer((server) -> server
					.opaqueToken((opaqueToken) -> opaqueToken
						.introspector(mock(OpaqueTokenIntrospector.class))));
			return http.build();
			// @formatter:on
		}

		@RestController
		static class PrincipalController {

			@GetMapping("/name")
			String name(@AuthenticationPrincipal OAuth2AuthenticatedPrincipal principal) {
				return principal.getName();
			}

			@GetMapping("/opaque-token/{attribute}")
			String tokenAttribute(@AuthenticationPrincipal OAuth2AuthenticatedPrincipal principal,
					@PathVariable("attribute") String attribute) {
				return principal.getAttribute(attribute);
			}

			@GetMapping("/admin/scopes")
			List<String> scopes(
					@AuthenticationPrincipal(expression = "authorities") Collection<GrantedAuthority> authorities) {
				return authorities.stream().map(GrantedAuthority::getAuthority).collect(Collectors.toList());
			}

		}

	}

}
