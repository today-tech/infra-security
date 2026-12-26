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

import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.http.SessionCreationPolicy;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.test.context.support.WithMockUser;
import infra.security.web.SecurityFilterChain;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.user;
import static infra.security.test.web.servlet.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

@ExtendWith(InfraExtension.class)
@ContextConfiguration(classes = SecurityMockMvcRequestCustomizersAuthenticationStatelessTests.Config.class)
@WebAppConfiguration
public class SecurityMockMvcRequestCustomizersAuthenticationStatelessTests {

  @Autowired
  private ApplicationContext context;

  private MockMvc mvc;

  @BeforeEach
  public void setup() {
    this.mvc = MockMvcBuilders.webAppContextSetup(this.context).apply(infraSecurity()).build();
  }

  // SEC-2593
  @Test
  public void userRequestCustomizerWorksWithStateless() throws Exception {
    this.mvc.perform(get("/").with(user("user"))).andExpect(status().is2xxSuccessful());
  }

  // SEC-2593
  @WithMockUser
  @Test
  public void withMockUserWorksWithStateless() throws Exception {
    this.mvc.perform(get("/")).andExpect(status().is2xxSuccessful());
  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class Config {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.sessionManagement((management) -> management
              .sessionCreationPolicy(SessionCreationPolicy.STATELESS));
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager();
    }

    @RestController
    static class Controller {

      @RequestMapping("/")
      String hello() {
        return "Hello";
      }

    }

  }

}
