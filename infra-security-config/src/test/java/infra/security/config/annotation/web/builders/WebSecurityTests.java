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

package infra.security.config.annotation.web.builders;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.http.HttpStatus;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.annotation.web.configuration.WebSecurityCustomizer;
import infra.security.config.web.PathPatternRequestMatcherBuilderFactoryBean;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.security.web.firewall.HttpStatusRequestRejectedHandler;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.web.Filter;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import io.micrometer.observation.ObservationRegistry;
import io.micrometer.observation.ObservationTextPublisher;

import static infra.security.config.Customizer.withDefaults;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 */
public class WebSecurityTests {

  AnnotationConfigApplicationContext context;

  MockRequest request;

  MockResponse response;

  MockFilterChain chain;

  @Autowired
  Filter infraSecurityFilterChain;

  @BeforeEach
  public void setup() {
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
  public void requestRejectedHandlerInvoked() throws Exception {
    loadConfig(DefaultConfig.class);
    this.request.setRequestURI("/spring/\u0019path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(400);
  }

  @Test
  public void customRequestRejectedHandlerInvoked() throws Exception {
    loadConfig(RequestRejectedHandlerConfig.class);
    this.request.setRequestURI("/spring/\u0019path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(400);
  }

  @Test
  public void requestRejectedHandlerInvokedWhenOperationalObservationRegistry() throws Exception {
    loadConfig(ObservationRegistryConfig.class);
    this.request.setRequestURI("/spring/\u0019path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(400);
  }

  @Test
  public void ignoringWhenBuilderBeanWithBasePathThenHonorsBasePath() throws Exception {
    loadConfig(IgnoringBuilderBeanConfig.class);
    this.request.setRequestURI("/spring/path");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(this.request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(200);
    setup();
    this.request.setRequestURI("/path");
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
  static class DefaultConfig {

  }

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  static class MvcMatcherConfig {

    @Bean
    WebSecurityCustomizer webSecurityCustomizer(PathPatternRequestMatcher.Builder builder) {
      return (web) -> web.ignoring().requestMatchers(builder.matcher("/path"));
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.httpBasic(withDefaults())
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().denyAll());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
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
  static class MvcMatcherServletPathConfig {

    @Bean
    WebSecurityCustomizer webSecurityCustomizer(PathPatternRequestMatcher.Builder builder) {
      return (web) -> web.ignoring()
              .requestMatchers(builder.basePath("/spring").matcher("/path"))
              .requestMatchers("/notused");
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.httpBasic(withDefaults())
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().denyAll());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

    @RestController
    static class PathController {

      @RequestMapping("/path")
      String path() {
        return "path";
      }

    }

  }

  // gh-19128
  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  static class IgnoringBuilderBeanConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      PathPatternRequestMatcherBuilderFactoryBean bean = new PathPatternRequestMatcherBuilderFactoryBean();
      bean.setBasePath("/spring");
      return bean;
    }

    @Bean
    WebSecurityCustomizer webSecurityCustomizer() {
      return (web) -> web.ignoring().requestMatchers("/path");
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.httpBasic(withDefaults())
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().denyAll());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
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
  @EnableWebSecurity
  static class RequestRejectedHandlerConfig {

    @Bean
    WebSecurityCustomizer webSecurityCustomizer() {
      return (web) -> web
              .requestRejectedHandler(new HttpStatusRequestRejectedHandler(HttpStatus.BAD_REQUEST));
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ObservationRegistryConfig {

    @Bean
    ObservationRegistry observationRegistry() {
      ObservationRegistry observationRegistry = ObservationRegistry.create();
      observationRegistry.observationConfig().observationHandler(new ObservationTextPublisher());
      return observationRegistry;
    }

  }

}
