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

import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.access.AccessDeniedException;
import infra.security.access.prepost.PreAuthorize;
import infra.security.config.Customizer;
import infra.security.config.annotation.method.configuration.EnableMethodSecurity;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.test.context.support.WithMockUser;
import infra.security.web.context.SecurityContextHolderFilter;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static infra.security.test.web.servlet.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * Tests for {@link EnableMultiFactorAuthentication}.
 *
 * @author Rob Winch
 */
@ExtendWith(InfraExtension.class)
@WebAppConfiguration
public class EnableMultiFactorAuthenticationTests {

  private static final String ATTR_NAME = "infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers$SecurityContextRequestCustomizerSupport$TestSecurityContextRepository.REPO";

  @Autowired
  MockMvc mvc;

  @Autowired
  Service service;

  @Test
  @WithMockUser(authorities = { "ROLE_USER", FactorGrantedAuthority.OTT_AUTHORITY })
  public void formLoginWhenAuthenticatedThenMergedAuthorities() throws Exception {
    this.mvc.perform(formLogin())
            .andExpect(authenticated().withAuthorities("ROLE_USER", FactorGrantedAuthority.OTT_AUTHORITY,
                    FactorGrantedAuthority.PASSWORD_AUTHORITY));
  }

  @Test
  @WithMockUser(authorities = { FactorGrantedAuthority.PASSWORD_AUTHORITY, FactorGrantedAuthority.OTT_AUTHORITY })
  void webWhenAuthorized() throws Exception {
    this.mvc.perform(get("/")).andExpect(status().isOk());
  }

  @Test
  @WithMockUser
  void webWhenNotAuthorized() throws Exception {
    this.mvc.perform(get("/")).andExpect(status().isUnauthorized());
  }

  @Test
  @WithMockUser(authorities = { FactorGrantedAuthority.PASSWORD_AUTHORITY, FactorGrantedAuthority.OTT_AUTHORITY })
  void methodWhenAuthorized() throws Exception {
    Assertions.assertThatNoException().isThrownBy(() -> this.service.authenticated());
  }

  @Test
  @WithMockUser
  void methodWhenNotAuthorized() throws Exception {
    Assertions.assertThatExceptionOfType(AccessDeniedException.class)
            .isThrownBy(() -> this.service.authenticated());
  }

  @EnableWebSecurity
  @EnableMethodSecurity
  @Configuration
  @EnableMultiFactorAuthentication(
          authorities = { FactorGrantedAuthority.OTT_AUTHORITY, FactorGrantedAuthority.PASSWORD_AUTHORITY })
  static class Config {

    @Bean
    Service service() {
      return new Service();
    }

    @Bean
    MockMvc mvc(ApplicationContext context) {
      return MockMvcBuilders.webAppContextSetup(context).apply(infraSecurity()).build();
    }

    @Bean
    static Customizer<HttpSecurity> captureAuthn() {
      return (http) -> http.addFilterAfter(new Filter() {

        @Override
        public void doFilter(ServerHttpExchange http, FilterChain chain) throws Exception {
          try {
            chain.doFilter(http);
          }
          finally {
            http.setAttribute(ATTR_NAME, SecurityContextHolder.getContext());
          }
        }
      }, SecurityContextHolderFilter.class);
    }

    @Bean
    @SuppressWarnings("deprecation")
    UserDetailsService userDetailsService() {
      UserDetails user = User.withDefaultPasswordEncoder()
              .username("user")
              .password("password")
              .roles("USER")
              .build();
      return new InMemoryUserDetailsManager(user);
    }

    @RestController
    static class OkController {

      @GetMapping("/")
      String ok() {
        return "ok";
      }

    }

  }

  static class Service {

    @PreAuthorize("isAuthenticated()")
    void authenticated() {
    }

  }

}
