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

package infra.security.config.annotation.authorization;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.core.annotation.Order;
import infra.security.authorization.AuthorizationManagerFactories;
import infra.security.config.Customizer;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.test.context.support.WithMockUser;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;

import static infra.security.test.web.servlet.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * Tests for {@link EnableMultiFactorAuthentication} with multiple
 * {@link Customizer}&lt;{@link AuthorizationManagerFactories.AdditionalRequiredFactorsBuilder}&gt;
 * beans.
 */
@ExtendWith(InfraExtension.class)
@WebAppConfiguration
@ContextConfiguration(
        classes = EnableMultiFactorAuthenticationMultipleCustomizersTests.ConfigWithMultipleCustomizers.class)
class EnableMultiFactorAuthenticationMultipleCustomizersTests {

  @Autowired
  MockMvc mvc;

  @Test
  @WithMockUser(username = "user", authorities = "ROLE_USER")
  void whenCustomizerAppliedThenConditionalMfaUsed() throws Exception {
    this.mvc.perform(get("/")).andExpect(status().isOk());
  }

  @Test
  @WithMockUser(username = "admin", authorities = "ROLE_USER")
  void whenCustomizersAppliedAndConditionTrueThenMfaRequired() throws Exception {
    this.mvc.perform(get("/")).andExpect(status().isUnauthorized());
  }

  @Test
  @WithMockUser(username = "admin", authorities = { "ROLE_USER", FactorGrantedAuthority.PASSWORD_AUTHORITY,
          FactorGrantedAuthority.OTT_AUTHORITY })
  void whenCustomizersAppliedAndConditionTrueWithMfaThenAuthorized() throws Exception {
    this.mvc.perform(get("/")).andExpect(status().isOk());
  }

  @Test
  @WithMockUser(username = "manager", authorities = "ROLE_USER")
  void whenSecondCustomizerAppliedAndConditionTrueThenMfaRequired() throws Exception {
    this.mvc.perform(get("/")).andExpect(status().isUnauthorized());
  }

  @EnableWebSecurity
  @Configuration
  @EnableMultiFactorAuthentication(
          authorities = { FactorGrantedAuthority.OTT_AUTHORITY, FactorGrantedAuthority.PASSWORD_AUTHORITY })
  static class ConfigWithMultipleCustomizers {

    @Bean
    @Order(1)
    Customizer<AuthorizationManagerFactories.AdditionalRequiredFactorsBuilder<Object>> adminCustomizer() {
      return (builder) -> builder.withWhen(
              (current) -> (auth) -> "admin".equals(auth.getName()) || (current != null && current.test(auth)));
    }

    @Bean
    @Order(2)
    Customizer<AuthorizationManagerFactories.AdditionalRequiredFactorsBuilder<Object>> managerCustomizer() {
      return (builder) -> builder.withWhen(
              (current) -> (auth) -> "manager".equals(auth.getName()) || (current != null && current.test(auth)));
    }

    @Bean
    MockMvc mvc(ApplicationContext context) {
      return MockMvcBuilders.webAppContextSetup(context).apply(infraSecurity()).build();
    }

    @Bean
    @SuppressWarnings("deprecation")
    UserDetailsService userDetailsService() {
      UserDetails user = User.withDefaultPasswordEncoder()
              .username("user")
              .password("password")
              .roles("USER")
              .build();
      UserDetails admin = User.withDefaultPasswordEncoder()
              .username("admin")
              .password("password")
              .roles("USER")
              .build();
      UserDetails manager = User.withDefaultPasswordEncoder()
              .username("manager")
              .password("password")
              .roles("USER")
              .build();
      return new InMemoryUserDetailsManager(user, admin, manager);
    }

    @RestController
    static class OkController {

      @GetMapping("/")
      String ok() {
        return "ok";
      }

    }

  }

}
