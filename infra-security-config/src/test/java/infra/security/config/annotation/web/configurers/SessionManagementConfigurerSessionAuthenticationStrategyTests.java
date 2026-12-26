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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.session.SessionAuthenticationStrategy;
import infra.test.web.mock.MockMvc;
import infra.web.ServerHttpExchange;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * @author Joe Grandja
 */
@ExtendWith(InfraTestContextExtension.class)
public class SessionManagementConfigurerSessionAuthenticationStrategyTests {

  @Autowired
  private MockMvc mvc;

  public final InfraTestContext infra = new InfraTestContext(this);

  @Test
  public void requestWhenCustomSessionAuthenticationStrategyProvidedThenCalled() throws Exception {
    this.infra.register(CustomSessionAuthenticationStrategyConfig.class).autowire();
    this.mvc.perform(formLogin().user("user").password("password"));
    verify(CustomSessionAuthenticationStrategyConfig.customSessionAuthenticationStrategy)
            .onAuthentication(any(Authentication.class), any(ServerHttpExchange.class));
  }

  @Configuration
  @EnableWebSecurity
  static class CustomSessionAuthenticationStrategyConfig {

    static SessionAuthenticationStrategy customSessionAuthenticationStrategy = mock(
            SessionAuthenticationStrategy.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http
              .formLogin(withDefaults())
              .sessionManagement((management) -> management
                      .sessionAuthenticationStrategy(customSessionAuthenticationStrategy));
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

}
