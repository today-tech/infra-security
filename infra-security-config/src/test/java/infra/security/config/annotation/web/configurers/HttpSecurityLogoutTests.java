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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.web.servlet.TestMockHttpServletRequests.post;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 *
 */
public class HttpSecurityLogoutTests {

  AnnotationConfigApplicationContext context;

  MockResponse response;

  MockFilterChain chain;

  @Autowired
  FilterChainProxy infraSecurityFilterChain;

  @BeforeEach
  public void setup() {
    this.response = new MockResponse();
    this.chain = new MockFilterChain();
  }

  @AfterEach
  public void cleanup() {
    if (this.context != null) {
      this.context.close();
    }
  }

  // SEC-2848
  @Test
  public void clearAuthenticationFalse() throws Exception {
    loadConfig(ClearAuthenticationFalseConfig.class);
    SecurityContext currentContext = SecurityContextHolder.createEmptyContext();
    currentContext.setAuthentication(new TestingAuthenticationToken("user", "password", "ROLE_USER"));
    MockRequest request = post("/logout").build();
    request.getSession()
            .setAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY, currentContext);
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, this.response), this.chain);
    assertThat(currentContext.getAuthentication()).isNotNull();
  }

  public void loadConfig(Class<?>... configs) {
    this.context = new AnnotationConfigApplicationContext();
    this.context.register(configs);
    this.context.refresh();
    this.context.getAutowireCapableBeanFactory().autowireBean(this);
  }

  @EnableWebSecurity
  @Configuration
  static class ClearAuthenticationFalseConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.csrf((csrf) -> csrf.disable())
				.logout((logout) -> logout
					.clearAuthentication(false));
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager();
    }

  }

}
