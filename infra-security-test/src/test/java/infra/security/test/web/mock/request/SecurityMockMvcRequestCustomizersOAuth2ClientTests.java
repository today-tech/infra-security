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

package infra.security.test.web.mock.request;

import infra.web.ServerHttpExchange;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.web.mock.MockServerHttpExchange;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.Authentication;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.security.oauth2.client.OAuth2AuthorizedClientManager;
import infra.security.oauth2.client.annotation.RegisteredOAuth2AuthorizedClient;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.registration.TestClientRegistrations;
import infra.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import infra.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.TestOAuth2AccessTokens;
import infra.security.test.context.TestSecurityContextHolder;
import infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.OAuth2ClientRequestCustomizer.TestOAuth2AuthorizedClientRepository;
import infra.security.web.SecurityFilterChain;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.util.ReflectionTestUtils;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.context.ApplicationContext;
import infra.web.config.annotation.EnableWebMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.oauth2Client;
import static infra.security.test.web.mock.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;

/**
 * Tests for {@link SecurityMockMvcRequestCustomizers#oidcLogin()}
 *
 * @author Josh Cummings
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration
@WebAppConfiguration
public class SecurityMockMvcRequestCustomizersOAuth2ClientTests {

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

	@AfterEach
	public void cleanup() {
		TestSecurityContextHolder.clearContext();
	}

	@Test
	public void oauth2ClientWhenUsingDefaultsThenException() throws Exception {
		MockServerHttpExchange exchange = new MockServerHttpExchange();
		assertThatIllegalArgumentException()
			.isThrownBy(() -> oauth2Client().customize(exchange.getRequest(), exchange))
			.withMessageContaining("ClientRegistration");
	}

	@Test
	public void oauth2ClientWhenUsingDefaultsThenProducesDefaultAuthorizedClient() throws Exception {
		this.mvc.perform(get("/access-token").with(oauth2Client("registration-id")))
			.andExpect(content().string("access-token"));
		this.mvc.perform(get("/client-id").with(oauth2Client("registration-id")))
			.andExpect(content().string("test-client"));
	}

	@Test
	public void oauth2ClientWhenClientRegistrationThenUses() throws Exception {
		ClientRegistration clientRegistration = TestClientRegistrations.clientRegistration()
			.registrationId("registration-id")
			.clientId("client-id")
			.build();
		this.mvc.perform(get("/client-id").with(oauth2Client().clientRegistration(clientRegistration)))
			.andExpect(content().string("client-id"));
	}

	@Test
	public void oauth2ClientWhenClientRegistrationConsumerThenUses() throws Exception {
		this.mvc
			.perform(get("/client-id")
				.with(oauth2Client("registration-id").clientRegistration((c) -> c.clientId("client-id"))))
			.andExpect(content().string("client-id"));
	}

	@Test
	public void oauth2ClientWhenPrincipalNameThenUses() throws Exception {
		this.mvc.perform(get("/principal-name").with(oauth2Client("registration-id").principalName("test-subject")))
			.andExpect(content().string("test-subject"));
	}

	@Test
	public void oauth2ClientWhenAccessTokenThenUses() throws Exception {
		OAuth2AccessToken accessToken = TestOAuth2AccessTokens.noScopes();
		this.mvc.perform(get("/access-token").with(oauth2Client("registration-id").accessToken(accessToken)))
			.andExpect(content().string("no-scopes"));
	}

	@Test
	public void oauth2ClientWhenUsedOnceThenDoesNotAffectRemainingTests() throws Exception {
		this.mvc.perform(get("/client-id").with(oauth2Client("registration-id")))
			.andExpect(content().string("test-client"));
		OAuth2AuthorizedClient client = new OAuth2AuthorizedClient(TestClientRegistrations.clientRegistration().build(),
				"sub", TestOAuth2AccessTokens.noScopes());
		OAuth2AuthorizedClientRepository repository = this.context.getBean(OAuth2AuthorizedClientRepository.class);
		given(repository.loadAuthorizedClient(eq("registration-id"), any(Authentication.class),
				any(ServerHttpExchange.class)))
			.willReturn(client);
		this.mvc.perform(get("/client-id")).andExpect(content().string("client-id"));
		verify(repository).loadAuthorizedClient(eq("registration-id"), any(Authentication.class),
				any(ServerHttpExchange.class));
	}

	// gh-13113
	@Test
	public void oauth2ClientWhenUsedThenSetsClientToRepository() throws Exception {
		ServerHttpExchange request = this.mvc.perform(get("/client-id").with(oauth2Client("registration-id")))
			.andExpect(content().string("test-client"))
			.andReturn()
			.getExchange();
		OAuth2AuthorizedClientManager manager = this.context.getBean(OAuth2AuthorizedClientManager.class);
		OAuth2AuthorizedClientRepository repository = (OAuth2AuthorizedClientRepository) ReflectionTestUtils
			.getField(manager, "authorizedClientRepository");
		assertThat(repository).isInstanceOf(TestOAuth2AuthorizedClientRepository.class);
		assertThat((OAuth2AuthorizedClient) repository.loadAuthorizedClient("id", null, request)).isNotNull();
	}

	@Configuration
	@EnableWebSecurity
	@EnableWebMvc
	static class OAuth2ClientConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			http
				.authorizeHttpRequests((authz) -> authz
						.anyRequest().permitAll()
				)
				.oauth2Client(withDefaults());
			return http.build();
			// @formatter:on
		}

		@Bean
		OAuth2AuthorizedClientManager authorizedClientManager(ClientRegistrationRepository clients,
				OAuth2AuthorizedClientRepository authorizedClients) {
			return new DefaultOAuth2AuthorizedClientManager(clients, authorizedClients);
		}

		@Bean
		ClientRegistrationRepository clientRegistrationRepository() {
			return mock(ClientRegistrationRepository.class);
		}

		@Bean
		OAuth2AuthorizedClientRepository authorizedClientRepository() {
			return mock(OAuth2AuthorizedClientRepository.class);
		}

		@RestController
		static class PrincipalController {

			@GetMapping("/access-token")
			String accessToken(
					@RegisteredOAuth2AuthorizedClient("registration-id") OAuth2AuthorizedClient authorizedClient) {
				return authorizedClient.getAccessToken().getTokenValue();
			}

			@GetMapping("/principal-name")
			String principalName(
					@RegisteredOAuth2AuthorizedClient("registration-id") OAuth2AuthorizedClient authorizedClient) {
				return authorizedClient.getPrincipalName();
			}

			@GetMapping("/client-id")
			String clientId(
					@RegisteredOAuth2AuthorizedClient("registration-id") OAuth2AuthorizedClient authorizedClient) {
				return authorizedClient.getClientRegistration().getClientId();
			}

		}

	}

}
