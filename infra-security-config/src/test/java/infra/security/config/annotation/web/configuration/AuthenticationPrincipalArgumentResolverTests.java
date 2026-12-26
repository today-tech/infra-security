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

package infra.security.config.annotation.web.configuration;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * @author Rob Winch
 *
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration
@WebAppConfiguration
public class AuthenticationPrincipalArgumentResolverTests {

  @Autowired
  ApplicationContext wac;

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void authenticationPrincipalExpressionWhenBeanExpressionSuppliedThenBeanUsed() throws Exception {
    User user = new User("user", "password", AuthorityUtils.createAuthorityList("ROLE_USER"));
    SecurityContext context = SecurityContextHolder.createEmptyContext();
    context.setAuthentication(
            UsernamePasswordAuthenticationToken.authenticated(user, user.getPassword(), user.getAuthorities()));
    SecurityContextHolder.setContext(context);
    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(this.wac).build();
    // @formatter:off
		mockMvc.perform(get("/users/self"))
				.andExpect(status().isOk())
				.andExpect(content().string("extracted-user"));
		// @formatter:on
  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class Config {

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

    @Bean
    public UsernameExtractor usernameExtractor() {
      return new UsernameExtractor();
    }

    @RestController
    static class UserController {

      @GetMapping("/users/self")
      public String usersSelf(
              @AuthenticationPrincipal(expression = "@usernameExtractor.extract(#this)") String userName) {
        return userName;
      }

    }

  }

  static class UsernameExtractor {

    public String extract(User u) {
      return "extracted-" + u.getUsername();
    }

  }

}
