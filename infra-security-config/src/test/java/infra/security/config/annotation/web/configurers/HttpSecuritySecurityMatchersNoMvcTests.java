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

import java.util.List;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.test.support.ClassPathExclusions;
import infra.security.web.DefaultSecurityFilterChain;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.test.util.ReflectionTestUtils;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.RestController;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.config.Customizer.withDefaults;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Marcus Da Coregio
 *
 */
@ClassPathExclusions("spring-webmvc-*.jar")
public class HttpSecuritySecurityMatchersNoMvcTests {

  AnnotationConfigApplicationContext context;

  MockRequest request;

  MockResponse response;

  MockFilterChain chain;

  @Autowired
  FilterChainProxy infraSecurityFilterChain;

  @BeforeEach
  public void setup() throws Exception {
    this.request = new MockRequest();
    this.request.setMethod("GET");
    this.response = new MockResponse();
    this.chain = new MockFilterChain();
  }

  @AfterEach
  public void cleanup() {
    if (this.context != null) {
      this.context.close();
    }
  }

  @Test
  public void securityMatcherWhenNoMvcThenAntMatcher() throws Exception {
    loadConfig(SecurityMatcherNoMvcConfig.class);
    this.request.setRequestURI("/path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(401);
    setup();
    this.request.setRequestURI("/path.html");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(200);
    setup();
    this.request.setRequestURI("/path/");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    List<RequestMatcher> requestMatchers = this.infraSecurityFilterChain.getFilterChains()
            .stream()
            .map((chain) -> ((DefaultSecurityFilterChain) chain).getRequestMatcher())
            .map((matcher) -> ReflectionTestUtils.getField(matcher, "requestMatchers"))
            .map((matchers) -> (List<RequestMatcher>) matchers)
            .findFirst()
            .get();
    assertThat(this.response.getStatus()).isEqualTo(200);
    assertThat(requestMatchers).hasOnlyElementsOfType(PathPatternRequestMatcher.class);
  }

  public void loadConfig(Class<?>... configs) {
    this.context = new AnnotationConfigApplicationContext();
    this.context.register(configs);
    this.context.refresh();
    this.context.getAutowireCapableBeanFactory().autowireBean(this);
  }

  @EnableWebSecurity
  @Configuration
  @Import(HttpSecuritySecurityMatchersTests.UsersConfig.class)
  static class SecurityMatcherNoMvcConfig {

    @Bean
    SecurityFilterChain appSecurity(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatcher("/path")
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().denyAll());
			// @formatter:on
      return http.build();
    }

    @RestController
    static class PathController {

      @RequestMapping("/path")
      String path() {
        return "path";
      }

    }

  }

}
