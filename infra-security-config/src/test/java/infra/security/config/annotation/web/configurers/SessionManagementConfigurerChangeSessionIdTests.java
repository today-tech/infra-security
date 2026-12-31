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

import infra.context.ConfigurableApplicationContext;
import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.security.web.csrf.CsrfToken;
import infra.security.web.csrf.CsrfTokenRequestHandler;
import infra.security.web.csrf.DeferredCsrfToken;
import infra.security.web.csrf.HttpSessionCsrfTokenRepository;
import infra.security.web.csrf.XorCsrfTokenRequestAttributeHandler;
import infra.web.Filter;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.web.TestMockHttpRequests.post;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 */
public class SessionManagementConfigurerChangeSessionIdTests {

  MockResponse response;

  MockFilterChain chain;

  ConfigurableApplicationContext context;

  Filter infraSecurityFilterChain;

  @BeforeEach
  public void setup() {
    this.response = new MockResponse();
    this.chain = new MockFilterChain();
  }

  @AfterEach
  public void teardown() {
    if (this.context != null) {
      this.context.close();
    }
  }

  @Test
  public void changeSessionIdThenPreserveParameters() throws Exception {
    MockRequest request = post("/login").param("username", "user").param("password", "password").build();
    String id = request.getSession().getId();
    request.getSession();
    HttpSessionCsrfTokenRepository repository = new HttpSessionCsrfTokenRepository();
    CsrfTokenRequestHandler handler = new XorCsrfTokenRequestAttributeHandler();
    MockServerHttpExchange context1 = new MockServerHttpExchange(request, response);
    DeferredCsrfToken deferredCsrfToken = repository.loadDeferredToken(context1);
    handler.handle(context1, deferredCsrfToken);
    CsrfToken token = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
    request.setParameter(token.getParameterName(), token.getToken());
    request.getSession().setAttribute("attribute1", "value1");
    loadConfig(SessionManagementDefaultSessionFixationChangeSessionIdConfig.class);
    this.infraSecurityFilterChain.doFilter(context1, this.chain);
    assertThat(request.getSession().getId()).isNotEqualTo(id);
    assertThat(request.getSession().getAttribute("attribute1")).isEqualTo("value1");
  }

  private void loadConfig(Class<?>... classes) {
    AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
    context.register(classes);
    context.refresh();
    this.context = context;
    this.infraSecurityFilterChain = this.context.getBean("infraSecurityFilterChain", Filter.class);
  }

  @Configuration
  @EnableWebSecurity
  static class SessionManagementDefaultSessionFixationChangeSessionIdConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.sessionManagement(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

}
