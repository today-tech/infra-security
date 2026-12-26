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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.GrantedAuthority;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.security.oauth2.client.annotation.RegisteredOAuth2AuthorizedClient;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.registration.TestClientRegistrations;
import infra.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import infra.security.oauth2.core.user.DefaultOAuth2User;
import infra.security.oauth2.core.user.OAuth2User;
import infra.security.web.SecurityFilterChain;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.annotation.GetMapping;
import infra.web.annotation.PathVariable;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.oauth2Login;
import static infra.security.test.web.servlet.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.mockito.Mockito.mock;

/**
 * Tests for {@link SecurityMockMvcRequestCustomizers#oauth2Login()}
 *
 * @author Josh Cummings
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration
@WebAppConfiguration
public class SecurityMockMvcRequestCustomizersOAuth2LoginTests {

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
  public void oauth2LoginWhenUsingDefaultsThenProducesDefaultAuthentication() throws Exception {
    this.mvc.perform(get("/name").with(oauth2Login())).andExpect(content().string("user"));
    this.mvc.perform(get("/admin/id-token/name").with(oauth2Login())).andExpect(status().isForbidden());
  }

  @Test
  public void oauth2LoginWhenUsingDefaultsThenProducesDefaultAuthorizedClient() throws Exception {
    this.mvc.perform(get("/client-id").with(oauth2Login())).andExpect(content().string("test-client"));
  }

  @Test
  public void oauth2LoginWhenAuthoritiesSpecifiedThenGrantsAccess() throws Exception {
    this.mvc
            .perform(get("/admin/scopes").with(oauth2Login().authorities(new SimpleGrantedAuthority("SCOPE_admin"))))
            .andExpect(content().string("[\"SCOPE_admin\"]"));
  }

  @Test
  public void oauth2LoginWhenAttributeSpecifiedThenUserHasAttribute() throws Exception {
    this.mvc
            .perform(get("/attributes/iss")
                    .with(oauth2Login().attributes((a) -> a.put("iss", "https://idp.example.org"))))
            .andExpect(content().string("https://idp.example.org"));
  }

  @Test
  public void oauth2LoginWhenNameSpecifiedThenUserHasName() throws Exception {
    OAuth2User oauth2User = new DefaultOAuth2User(AuthorityUtils.commaSeparatedStringToAuthorityList("SCOPE_read"),
            Collections.singletonMap("custom-attribute", "test-subject"), "custom-attribute");
    this.mvc.perform(get("/attributes/custom-attribute").with(oauth2Login().oauth2User(oauth2User)))
            .andExpect(content().string("test-subject"));
    this.mvc.perform(get("/name").with(oauth2Login().oauth2User(oauth2User)))
            .andExpect(content().string("test-subject"));
    this.mvc.perform(get("/client-name").with(oauth2Login().oauth2User(oauth2User)))
            .andExpect(content().string("test-subject"));
  }

  @Test
  public void oauth2LoginWhenClientRegistrationSpecifiedThenUses() throws Exception {
    this.mvc
            .perform(get("/client-id")
                    .with(oauth2Login().clientRegistration(TestClientRegistrations.clientRegistration().build())))
            .andExpect(content().string("client-id"));
  }

  @Test
  public void oauth2LoginWhenOAuth2UserSpecifiedThenLastCalledTakesPrecedence() throws Exception {
    OAuth2User oauth2User = new DefaultOAuth2User(AuthorityUtils.createAuthorityList("SCOPE_read"),
            Collections.singletonMap("username", "user"), "username");
    this.mvc
            .perform(get("/attributes/sub")
                    .with(oauth2Login().attributes((a) -> a.put("sub", "bar")).oauth2User(oauth2User)))
            .andExpect(status().isOk())
            .andExpect(content().string("no-attribute"));
    this.mvc
            .perform(get("/attributes/sub")
                    .with(oauth2Login().oauth2User(oauth2User).attributes((a) -> a.put("sub", "bar"))))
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
				.authorizeHttpRequests((authorize) -> authorize
						.requestMatchers("/admin/**").hasAuthority("SCOPE_admin")
						.anyRequest().hasAuthority("SCOPE_read")
				).oauth2Login(withDefaults());
			return http.build();
			// @formatter:on
    }

    @Bean
    ClientRegistrationRepository clientRegistrationRepository() {
      return mock(ClientRegistrationRepository.class);
    }

    @Bean
    OAuth2AuthorizedClientRepository oAuth2AuthorizedClientRepository() {
      return mock(OAuth2AuthorizedClientRepository.class);
    }

    @RestController
    static class PrincipalController {

      @GetMapping("/name")
      String name(@AuthenticationPrincipal OAuth2User oauth2User) {
        return oauth2User.getName();
      }

      @GetMapping("/client-id")
      String authorizedClient(@RegisteredOAuth2AuthorizedClient OAuth2AuthorizedClient authorizedClient) {
        return authorizedClient.getClientRegistration().getClientId();
      }

      @GetMapping("/client-name")
      String clientName(@RegisteredOAuth2AuthorizedClient OAuth2AuthorizedClient authorizedClient) {
        return authorizedClient.getPrincipalName();
      }

      @GetMapping("/attributes/{attribute}")
      String attributes(@AuthenticationPrincipal OAuth2User oauth2User,
              @PathVariable("attribute") String attribute) {
        return Optional.ofNullable((String) oauth2User.getAttribute(attribute)).orElse("no-attribute");
      }

      @GetMapping("/admin/scopes")
      List<String> scopes(
              @AuthenticationPrincipal(expression = "authorities") Collection<GrantedAuthority> authorities) {
        return authorities.stream().map(GrantedAuthority::getAuthority).collect(Collectors.toList());
      }

    }

  }

}
