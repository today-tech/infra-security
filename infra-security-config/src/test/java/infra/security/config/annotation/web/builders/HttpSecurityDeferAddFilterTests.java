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

import org.assertj.core.api.ListAssert;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.util.List;
import java.util.stream.Collectors;

import infra.beans.factory.UnsatisfiedDependencyException;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.access.ExceptionTranslationFilter;
import infra.security.web.authentication.UsernamePasswordAuthenticationFilter;
import infra.security.web.context.SecurityContextHolderFilter;
import infra.security.web.context.request.async.WebAsyncManagerIntegrationFilter;
import infra.security.web.header.HeaderWriterFilter;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

@ExtendWith(InfraTestContextExtension.class)
public class HttpSecurityDeferAddFilterTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Test
  public void addFilterAfterFilterNotRegisteredYetThenThrowIllegalArgument() {
    assertThatExceptionOfType(UnsatisfiedDependencyException.class)
            .isThrownBy(() -> this.spring.register(MyOtherFilterAfterMyFilterNotRegisteredYetConfig.class).autowire())
            .havingRootCause()
            .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  public void addFilterBeforeFilterNotRegisteredYetThenThrowIllegalArgument() {
    assertThatExceptionOfType(UnsatisfiedDependencyException.class)
            .isThrownBy(() -> this.spring.register(MyOtherFilterBeforeMyFilterNotRegisteredYetConfig.class).autowire())
            .havingRootCause()
            .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  public void addFilterAfterWhenSameFilterDifferentPlacesThenOrderCorrect() {
    this.spring.register(MyFilterMultipleAfterConfig.class).autowire();

    assertThatFilters().containsSubsequence(WebAsyncManagerIntegrationFilter.class, MyFilter.class,
            ExceptionTranslationFilter.class, MyFilter.class);
  }

  @Test
  public void addFilterBeforeWhenSameFilterDifferentPlacesThenOrderCorrect() {
    this.spring.register(MyFilterMultipleBeforeConfig.class).autowire();

    assertThatFilters().containsSubsequence(MyFilter.class, WebAsyncManagerIntegrationFilter.class, MyFilter.class,
            ExceptionTranslationFilter.class);
  }

  @Test
  public void addFilterAtWhenSameFilterDifferentPlacesThenOrderCorrect() {
    this.spring.register(MyFilterMultipleAtConfig.class).autowire();

    assertThatFilters().containsSubsequence(MyFilter.class, WebAsyncManagerIntegrationFilter.class, MyFilter.class,
            ExceptionTranslationFilter.class);
  }

  @Test
  public void addFilterAfterWhenAfterCustomFilterThenOrderCorrect() {
    this.spring.register(MyOtherFilterRelativeToMyFilterAfterConfig.class).autowire();

    assertThatFilters().containsSubsequence(WebAsyncManagerIntegrationFilter.class, MyFilter.class,
            MyOtherFilter.class);
  }

  @Test
  public void addFilterBeforeWhenBeforeCustomFilterThenOrderCorrect() {
    this.spring.register(MyOtherFilterRelativeToMyFilterBeforeConfig.class).autowire();

    assertThatFilters().containsSubsequence(MyOtherFilter.class, MyFilter.class,
            WebAsyncManagerIntegrationFilter.class);
  }

  @Test
  public void addFilterAtWhenAtCustomFilterThenOrderCorrect() {
    this.spring.register(MyOtherFilterRelativeToMyFilterAtConfig.class).autowire();

    assertThatFilters().containsSubsequence(WebAsyncManagerIntegrationFilter.class, MyFilter.class,
            MyOtherFilter.class, SecurityContextHolderFilter.class);
  }

  @Test
  public void addFilterBeforeWhenCustomFilterDifferentPlacesThenOrderCorrect() {
    this.spring.register(MyOtherFilterBeforeToMyFilterMultipleAfterConfig.class).autowire();

    assertThatFilters().containsSubsequence(WebAsyncManagerIntegrationFilter.class, MyOtherFilter.class,
            MyFilter.class, ExceptionTranslationFilter.class);
  }

  @Test
  public void addFilterBeforeAndAfterWhenCustomFiltersDifferentPlacesThenOrderCorrect() {
    this.spring.register(MyAnotherFilterRelativeToMyCustomFiltersMultipleConfig.class).autowire();

    assertThatFilters().containsSubsequence(HeaderWriterFilter.class, MyFilter.class, MyOtherFilter.class,
            MyOtherFilter.class, MyAnotherFilter.class, MyFilter.class, ExceptionTranslationFilter.class);
  }

  private ListAssert<Class<?>> assertThatFilters() {
    FilterChainProxy filterChain = this.spring.getContext().getBean(FilterChainProxy.class);
    List<Class<?>> filters = filterChain.getFilters("/")
            .stream()
            .map(Object::getClass)
            .collect(Collectors.toList());
    return assertThat(filters);
  }

  public static class MyFilter implements Filter {

    @Override
    public void doFilter(ServerHttpExchange http, FilterChain chain) throws Exception {
      chain.doFilter(http);
    }

  }

  static class MyOtherFilter implements Filter {

    @Override
    public void doFilter(ServerHttpExchange http, FilterChain chain) throws Exception {
      chain.doFilter(http);
    }

  }

  static class MyAnotherFilter implements Filter {

    @Override
    public void doFilter(ServerHttpExchange http, FilterChain chain) throws Exception {
      chain.doFilter(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class MyFilterMultipleAfterConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.addFilterAfter(new MyFilter(), WebAsyncManagerIntegrationFilter.class)
					.addFilterAfter(new MyFilter(), ExceptionTranslationFilter.class);
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class MyFilterMultipleBeforeConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.addFilterBefore(new MyFilter(), WebAsyncManagerIntegrationFilter.class)
					.addFilterBefore(new MyFilter(), ExceptionTranslationFilter.class);
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class MyFilterMultipleAtConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.addFilterAt(new MyFilter(), UsernamePasswordAuthenticationFilter.class);
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class MyOtherFilterRelativeToMyFilterAfterConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.addFilterAfter(new MyFilter(), WebAsyncManagerIntegrationFilter.class)
					.addFilterAfter(new MyOtherFilter(), MyFilter.class);
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class MyOtherFilterAfterMyFilterNotRegisteredYetConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.addFilterAfter(new MyOtherFilter(), MyFilter.class);
			// @formatter:on
      return http.build();
    }

  }

  @EnableWebSecurity
  static class MyOtherFilterBeforeMyFilterNotRegisteredYetConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.addFilterBefore(new MyOtherFilter(), MyFilter.class);
			// @formatter:on
      return http.build();
    }

  }

  @EnableWebSecurity
  static class MyOtherFilterRelativeToMyFilterBeforeConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.addFilterBefore(new MyFilter(), WebAsyncManagerIntegrationFilter.class)
					.addFilterBefore(new MyOtherFilter(), MyFilter.class);
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class MyOtherFilterRelativeToMyFilterAtConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.addFilterAt(new MyFilter(), WebAsyncManagerIntegrationFilter.class)
					.addFilterAt(new MyOtherFilter(), MyFilter.class);
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class MyOtherFilterBeforeToMyFilterMultipleAfterConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.addFilterAfter(new MyFilter(), WebAsyncManagerIntegrationFilter.class)
					.addFilterAfter(new MyFilter(), ExceptionTranslationFilter.class)
					.addFilterBefore(new MyOtherFilter(), MyFilter.class);
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class MyAnotherFilterRelativeToMyCustomFiltersMultipleConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.addFilterAfter(new MyFilter(), HeaderWriterFilter.class)
					.addFilterBefore(new MyOtherFilter(), ExceptionTranslationFilter.class)
					.addFilterAfter(new MyOtherFilter(), MyFilter.class)
					.addFilterAt(new MyAnotherFilter(), MyOtherFilter.class)
					.addFilterAfter(new MyFilter(), MyAnotherFilter.class);
			// @formatter:on
      return http.build();
    }

  }

}
