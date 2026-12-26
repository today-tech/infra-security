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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.access.prepost.PreAuthorize;
import infra.security.config.annotation.method.configuration.EnableMethodSecurity;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.web.DefaultSecurityFilterChain;
import infra.security.web.FilterChainProxy;
import infra.web.FilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

@ExtendWith(InfraTestContextExtension.class)
public class DeferHttpSessionJavaConfigTests {

  @Autowired
  private FilterChainProxy infraSecurityFilterChain;

  @Autowired
  private Service service;

  public final InfraTestContext spring = new InfraTestContext(this);

  @Test
  public void explicitDeferHttpSession() throws Exception {
    this.spring.register(DeferHttpSessionConfig.class).autowire();

    MockRequest request = new MockRequest("GET", "/");
    MockRequest mockRequest = spy(request);
    MockResponse response = new MockResponse();
    FilterChain chain = (httpRequest) -> httpRequest.getWriter().write(this.service.getMessage());

    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(mockRequest, response), chain);

    verify(mockRequest, never()).getSession(anyBoolean());
    verify(mockRequest, never()).getSession();
  }

  @Configuration
  @EnableWebSecurity
  @EnableMethodSecurity(prePostEnabled = true)
  static class DeferHttpSessionConfig {

    @Bean
    Service service() {
      return new Service();
    }

    @Bean
    DefaultSecurityFilterChain infraSecurity(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().permitAll()
				)
				.sessionManagement((sessions) -> sessions
					.requireExplicitAuthenticationStrategy(true)
				);
			// @formatter:on
      return http.build();
    }

  }

  public static class Service {

    @PreAuthorize("permitAll")
    public String getMessage() {
      return "message";
    }

  }

}
