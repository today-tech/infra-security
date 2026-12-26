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

package infra.security.config.core;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.http.HttpStatus;
import infra.security.access.AccessDeniedException;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import infra.security.config.annotation.method.configuration.EnableMethodSecurity;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

@ExtendWith(InfraExtension.class)
@ContextConfiguration
public class GrantedAuthorityDefaultsJcTests {

  @Autowired
  FilterChainProxy infraSecurityFilterChain;

  @Autowired
  MessageService messageService;

  MockRequest request;

  MockResponse response;

  MockFilterChain chain;

  @BeforeEach
  public void setup() {
    setup("USER");
    this.request = new MockRequest("GET", "");
    this.request.setMethod("GET");
    this.response = new MockResponse();
    this.chain = new MockFilterChain();
  }

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void doFilter() throws Exception {
    SecurityContext context = SecurityContextHolder.getContext();
    this.request.getSession()
            .setAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY, context);
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(200);
  }

  @Test
  public void doFilterDenied() throws Exception {
    setup("DENIED");
    SecurityContext context = SecurityContextHolder.getContext();
    this.request.getSession()
            .setAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY, context);
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.FORBIDDEN.value());
  }

  @Test
  public void message() {
    this.messageService.getMessage();
  }

  @Test
  public void jsrMessage() {
    this.messageService.getJsrMessage();
  }

  @Test
  public void messageDenied() {
    setup("DENIED");
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.messageService::getMessage);
  }

  @Test
  public void jsrMessageDenied() {
    setup("DENIED");
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.messageService::getJsrMessage);
  }

  // SEC-2926
  @Test
  public void doFilterIsUserInRole() throws Exception {
    SecurityContext context = SecurityContextHolder.getContext();
    this.request.getSession()
            .setAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY, context);
    this.chain = new MockFilterChain() {

      @Override
      public void doFilter(ServerHttpExchange context) throws Exception {
        super.doFilter(context);
      }
    };
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(this.chain.getRequest()).isNotNull();
  }

  private void setup(String role) {
    TestingAuthenticationToken user = new TestingAuthenticationToken("user", "password", role);
    SecurityContextHolder.getContext().setAuthentication(user);
  }

  @Configuration
  @EnableWebSecurity
  @EnableMethodSecurity(prePostEnabled = true, jsr250Enabled = true)
  static class Config {

    @Autowired
    void configureGlobal(AuthenticationManagerBuilder auth) throws Exception {
      // @formatter:off
			auth
				.inMemoryAuthentication()
					.withUser("user").password("password").roles("USER");
			// @formatter:on
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests.anyRequest().hasRole("USER"));
			return http.build();
			// @formatter:on
    }

    @Bean
    MessageService messageService() {
      return new HelloWorldMessageService();
    }

    @Bean
    static GrantedAuthorityDefaults grantedAuthorityDefaults() {
      return new GrantedAuthorityDefaults("");
    }

  }

}
