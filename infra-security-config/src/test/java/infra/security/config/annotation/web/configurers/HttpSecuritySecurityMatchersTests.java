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
import infra.context.annotation.Import;
import infra.core.Ordered;
import infra.core.annotation.Order;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.web.PathPatternRequestMatcherBuilderFactoryBean;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.config.Customizer.withDefaults;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 *
 */
public class HttpSecuritySecurityMatchersTests {

  AnnotationConfigApplicationContext context;

  MockRequest request;

  MockResponse response;

  MockFilterChain chain;

  @Autowired
  FilterChainProxy infraSecurityFilterChain;

  @BeforeEach
  public void setup() throws Exception {
    this.request = new MockRequest("GET", "");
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
  public void securityMatcherWhenMvcMatcherAndGetFiltersNoUnsupportedMethodExceptionFromDummyRequest() {
    loadConfig(SecurityMatcherMvcConfig.class);
    assertThat(this.infraSecurityFilterChain.getFilters("/path")).isNotEmpty();
  }

  @Test
  public void securityMatchersMvcMatcherServletPath() throws Exception {
    loadConfig(SecurityMatchersMvcMatcherServletPathConfig.class);
    this.request.setRequestURI("/spring/path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(401);
    setup();
    this.request.setRequestURI("/path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(200);
    setup();
    this.request.setRequestURI("/other/path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(200);
  }

  @Test
  public void securityMatchersWhensMvcMatcherServletPathInLambdaThenPathIsSecured() throws Exception {
    loadConfig(SecurityMatchersMvcMatcherServletPathInLambdaConfig.class);
    this.request.setRequestURI("/spring/path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(401);
    setup();
    this.request.setRequestURI("/path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(200);
    setup();
    this.request.setRequestURI("/other/path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(200);
  }

  @Test
  public void securityMatcherWhenBuilderBeanWithBasePathThenHonorsBasePath() throws Exception {
    loadConfig(SecurityMatcherBuilderBeanConfig.class);
    this.request.setRequestURI("/spring/path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(401);
    setup();
    this.request.setRequestURI("/path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(200);
  }

  @Test
  public void securityMatchersWhenBuilderBeanWithBasePathAndRawStringsThenHonorsBasePath() throws Exception {
    loadConfig(SecurityMatchersBuilderBeanConfig.class);
    this.request.setRequestURI("/spring/path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(401);
    setup();
    this.request.setRequestURI("/path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(200);
  }

  @Test
  public void securityMatchersWhenMultiMvcMatcherInLambdaThenAllPathsAreDenied() throws Exception {
    loadConfig(MultiMvcMatcherInLambdaConfig.class);
    this.request.setRequestURI("/test-1");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(401);
    setup();
    this.request.setRequestURI("/test-2");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(401);
    setup();
    this.request.setRequestURI("/test-3");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(401);
  }

  @Test
  public void securityMatchersWhenMultiMvcMatcherThenAllPathsAreDenied() throws Exception {
    loadConfig(MultiMvcMatcherConfig.class);
    this.request.setRequestURI("/test-1");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(401);
    setup();
    this.request.setRequestURI("/test-2");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(401);
    setup();
    this.request.setRequestURI("/test-3");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(401);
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
    @Order(Ordered.HIGHEST_PRECEDENCE)
    SecurityFilterChain first(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatchers((requests) -> requests
					.requestMatchers("/test-1")
					.requestMatchers("/test-2")
					.requestMatchers("/test-3")
				)
				.authorizeHttpRequests((authorize) -> authorize.anyRequest().denyAll())
				.httpBasic(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    SecurityFilterChain second(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatchers((requests) -> requests
					.requestMatchers("/test-1")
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
    @Order(Ordered.HIGHEST_PRECEDENCE)
    SecurityFilterChain first(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatchers((security) -> security
					.requestMatchers("/test-1")
					.requestMatchers("/test-2")
					.requestMatchers("/test-3"))
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().denyAll())
				.httpBasic(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    SecurityFilterChain second(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatchers((security) -> security
					.requestMatchers("/test-1"))
				.authorizeHttpRequests((authorize) -> authorize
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
  @EnableWebMvc
  @Configuration
  @Import(UsersConfig.class)
  static class SecurityMatcherMvcConfig {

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

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  @Import(UsersConfig.class)
  static class SecurityMatchersMvcMatcherConfig {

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

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  static class SecurityMatchersMvcMatcherInLambdaConfig {

    @Bean
    SecurityFilterChain appSecurity(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatchers((matchers) -> matchers
					.requestMatchers("/path")
				)
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().denyAll()
				);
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

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  @Import(UsersConfig.class)
  static class SecurityMatchersMvcMatcherServletPathConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      PathPatternRequestMatcherBuilderFactoryBean bean = new PathPatternRequestMatcherBuilderFactoryBean();
      bean.setBasePath("/spring");
      return bean;
    }

    @Bean
    SecurityFilterChain appSecurity(HttpSecurity http, PathPatternRequestMatcher.Builder builder) throws Exception {
      // @formatter:off
			http
				.securityMatchers((security) -> security
					.requestMatchers(builder.matcher("/path"))
					.requestMatchers(builder.matcher("/never-match"))
				)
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

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  @Import(UsersConfig.class)
  static class SecurityMatchersMvcMatcherServletPathInLambdaConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      PathPatternRequestMatcherBuilderFactoryBean bean = new PathPatternRequestMatcherBuilderFactoryBean();
      bean.setBasePath("/spring");
      return bean;
    }

    @Bean
    SecurityFilterChain appSecurity(HttpSecurity http, PathPatternRequestMatcher.Builder builder) throws Exception {
      // @formatter:off
			http
				.securityMatchers((matchers) -> matchers
					.requestMatchers(builder.matcher("/path"))
					.requestMatchers(builder.matcher("/never-match"))
				)
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().denyAll()
				);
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

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  @Import(UsersConfig.class)
  static class SecurityMatcherBuilderBeanConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      PathPatternRequestMatcherBuilderFactoryBean bean = new PathPatternRequestMatcherBuilderFactoryBean();
      bean.setBasePath("/spring");
      return bean;
    }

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

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  @Import(UsersConfig.class)
  static class SecurityMatchersBuilderBeanConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      PathPatternRequestMatcherBuilderFactoryBean bean = new PathPatternRequestMatcherBuilderFactoryBean();
      bean.setBasePath("/spring");
      return bean;
    }

    @Bean
    SecurityFilterChain appSecurity(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatchers((matchers) -> matchers
					.requestMatchers("/path")
				)
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().denyAll()
				);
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

  @Configuration
  static class UsersConfig {

    @Bean
    UserDetailsService userDetailsService() {
      UserDetails user = User.withDefaultPasswordEncoder()
              .username("user")
              .password("password")
              .roles("USER")
              .build();
      return new InMemoryUserDetailsManager(user);
    }

  }

}
