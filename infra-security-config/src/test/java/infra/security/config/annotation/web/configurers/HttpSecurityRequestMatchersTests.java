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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.core.Ordered;
import infra.core.annotation.Order;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.web.PathPatternRequestMatcherBuilderFactoryBean;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.util.matcher.PathPatternRequestMatcher;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.web.TestMockHttpRequests.get;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 *
 */
public class HttpSecurityRequestMatchersTests {

  AnnotationConfigApplicationContext context;

  @Autowired
  FilterChainProxy infraSecurityFilterChain;

  @AfterEach
  public void cleanup() {
    if (this.context != null) {
      this.context.close();
    }
  }

  @Test
  public void mvcMatcherGetFiltersNoUnsupportedMethodExceptionFromDummyRequest() {
    loadConfig(MvcMatcherConfig.class);
    assertThat(this.infraSecurityFilterChain.getFilters("/path")).isNotEmpty();
  }

  @ParameterizedTest
  @ValueSource(classes = { RequestMatchersMvcMatcherBasePathConfig.class,
          RequestMatchersMvcMatcherBasePathInLambdaConfig.class })
  void basePathSecuresOnlyMatchingRequests(Class<?> config) throws Exception {
    loadConfig(config);
    assertRequestStatus("/spring/path", 401);
    assertRequestStatus("/path", 200);
    assertRequestStatus("/other/path", 200);
  }

  @ParameterizedTest
  @ValueSource(classes = { MultiMvcMatcherConfig.class, MultiMvcMatcherInLambdaConfig.class })
  void multipleMatchersSecureAllConfiguredPaths(Class<?> config) throws Exception {
    loadConfig(config);
    assertRequestStatus("/test-1", 401);
    assertRequestStatus("/test-2", 401);
    assertRequestStatus("/test-3", 401);
  }

  private void assertRequestStatus(String uri, int expectedStatus) throws Exception {
    MockServerHttpExchange exchange = get(uri).buildContext();
    this.infraSecurityFilterChain.doFilter(exchange, new MockFilterChain());
    assertThat(exchange.getResponse().getStatus()).as("GET %s", uri).isEqualTo(expectedStatus);
  }

  public void loadConfig(Class<?>... configs) {
    this.context = new AnnotationConfigApplicationContext();
    this.context.register(configs);
    this.context.refresh();
    this.context.getAutowireCapableBeanFactory().autowireBean(this);
  }

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  static class MultiMvcMatcherInLambdaConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      return new PathPatternRequestMatcherBuilderFactoryBean();
    }

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    SecurityFilterChain first(HttpSecurity http, PathPatternRequestMatcher.Builder builder) throws Exception {
      // @formatter:off
			http
				.securityMatchers((requests) -> requests
					.requestMatchers(builder.matcher("/test-1"))
					.requestMatchers(builder.matcher("/test-2"))
					.requestMatchers(builder.matcher("/test-3"))
				)
				.authorizeHttpRequests((authorize) -> authorize.anyRequest().denyAll())
				.httpBasic(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    SecurityFilterChain second(HttpSecurity http, PathPatternRequestMatcher.Builder builder) throws Exception {
      // @formatter:off
			http
				.securityMatchers((requests) -> requests
					.requestMatchers(builder.matcher("/test-1"))
				)
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().permitAll()
				);
			// @formatter:on
      return http.build();
    }

    @RestController
    static class PathController {

      @RequestMapping({ "/test-1", "/test-2", "/test-3" })
      String path() {
        return "path";
      }

    }

  }

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  static class MultiMvcMatcherConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      return new PathPatternRequestMatcherBuilderFactoryBean();
    }

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    SecurityFilterChain first(HttpSecurity http, PathPatternRequestMatcher.Builder builder) throws Exception {
      // @formatter:off
			http
				.securityMatchers((security) -> security
					.requestMatchers(builder.matcher("/test-1"))
					.requestMatchers(builder.matcher("/test-2"))
					.requestMatchers(builder.matcher("/test-3")))
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().denyAll())
				.httpBasic(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    SecurityFilterChain second(HttpSecurity http, PathPatternRequestMatcher.Builder builder) throws Exception {
      // @formatter:off
			http
				.securityMatchers((security) -> security
					.requestMatchers(builder.matcher("/test-1")))
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().permitAll());
			// @formatter:on
      return http.build();
    }

    @RestController
    static class PathController {

      @RequestMapping({ "/test-1", "/test-2", "/test-3" })
      String path() {
        return "path";
      }

    }

  }

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  static class MvcMatcherConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      return new PathPatternRequestMatcherBuilderFactoryBean();
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, PathPatternRequestMatcher.Builder builder) throws Exception {
      // @formatter:off
			http
				.securityMatcher(builder.matcher("/path"))
				.httpBasic(withDefaults())
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().denyAll());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager();
    }

    @RestController
    static class PathController {

      @RequestMapping("/path")
      String path() {
        return "path";
      }

    }

  }

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  static class RequestMatchersMvcMatcherConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      return new PathPatternRequestMatcherBuilderFactoryBean();
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, PathPatternRequestMatcher.Builder builder) throws Exception {
      // @formatter:off
			http
				.securityMatchers((security) -> security
					.requestMatchers(builder.matcher("/path")))
				.httpBasic(withDefaults())
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().denyAll());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager();
    }

    @RestController
    static class PathController {

      @RequestMapping("/path")
      String path() {
        return "path";
      }

    }

  }

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  static class RequestMatchersMvcMatcherInLambdaConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      return new PathPatternRequestMatcherBuilderFactoryBean();
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, PathPatternRequestMatcher.Builder builder) throws Exception {
      // @formatter:off
			http
				.securityMatchers((secure) -> secure
						.requestMatchers(builder.matcher("/path"))
				)
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().denyAll()
				);
			return http.build();
			// @formatter:on
    }

    @RestController
    static class PathController {

      @RequestMapping("/path")
      String path() {
        return "path";
      }

    }

  }

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  static class RequestMatchersMvcMatcherBasePathConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      return new PathPatternRequestMatcherBuilderFactoryBean();
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, PathPatternRequestMatcher.Builder builder) throws Exception {
      // @formatter:off
			http
				.securityMatchers((security) -> security
					.requestMatchers(builder.basePath("/spring").matcher("/path"))
					.requestMatchers("/never-match"))
				.httpBasic(withDefaults())
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().denyAll());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager();
    }

    @RestController
    static class PathController {

      @RequestMapping("/path")
      String path() {
        return "path";
      }

    }

  }

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  static class RequestMatchersMvcMatcherBasePathInLambdaConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      return new PathPatternRequestMatcherBuilderFactoryBean();
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, PathPatternRequestMatcher.Builder builder) throws Exception {
      // @formatter:off
			http
				.securityMatchers((secure) -> secure
						.requestMatchers(builder.basePath("/spring").matcher("/path"))
						.requestMatchers("/never-match")
				)
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().denyAll()
				);
			return http.build();
			// @formatter:on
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
