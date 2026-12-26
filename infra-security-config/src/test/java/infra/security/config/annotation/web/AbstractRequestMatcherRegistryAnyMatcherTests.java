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

package infra.security.config.annotation.web;

import org.junit.jupiter.api.Test;

import infra.beans.factory.BeanCreationException;
import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.web.SecurityFilterChain;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RegexRequestMatcher;

import static infra.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link AbstractRequestMatcherRegistry}.
 *
 * @author Ankur Pathak
 */
public class AbstractRequestMatcherRegistryAnyMatcherTests {

  @Test
  public void antMatchersCanNotWorkAfterAnyRequest() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> loadConfig(AntMatchersAfterAnyRequestConfig.class));
  }

  @Test
  public void mvcMatchersCanNotWorkAfterAnyRequest() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> loadConfig(MvcMatchersAfterAnyRequestConfig.class));
  }

  @Test
  public void regexMatchersCanNotWorkAfterAnyRequest() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> loadConfig(RegexMatchersAfterAnyRequestConfig.class));
  }

  @Test
  public void anyRequestCanNotWorkAfterItself() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> loadConfig(AnyRequestAfterItselfConfig.class));
  }

  @Test
  public void requestMatchersCanNotWorkAfterAnyRequest() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> loadConfig(RequestMatchersAfterAnyRequestConfig.class));
  }

  private void loadConfig(Class<?>... configs) {
    AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
    context.setAllowCircularReferences(false);
    context.register(configs);
    context.refresh();
  }

  @Configuration
  @EnableWebSecurity
  static class AntMatchersAfterAnyRequestConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated()
					.requestMatchers(pathPattern("/demo/**")).permitAll());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class MvcMatchersAfterAnyRequestConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, PathPatternRequestMatcher.Builder builder) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated()
					.requestMatchers(builder.matcher("/demo/**")).permitAll());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RegexMatchersAfterAnyRequestConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated()
					.requestMatchers(new RegexRequestMatcher(".*", null)).permitAll());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class AnyRequestAfterItselfConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated()
					.anyRequest().permitAll());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RequestMatchersAfterAnyRequestConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated()
					.requestMatchers(pathPattern("/**")).permitAll());
			return http.build();
			// @formatter:on
    }

  }

}
