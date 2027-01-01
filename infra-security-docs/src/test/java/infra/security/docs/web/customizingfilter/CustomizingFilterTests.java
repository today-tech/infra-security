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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.docs.web.customizingfilter;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.util.List;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.http.HttpHeaders;
import infra.security.config.Customizer;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.userdetails.User;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.www.BasicAuthenticationFilter;
import infra.test.web.mock.MockMvc;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.header;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for customizing security filters.
 *
 */
@ExtendWith(InfraTestContextExtension.class)
public class CustomizingFilterTests {

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Autowired
  FilterChainProxy filterChainProxy;

  @Test
  public void filterChainWhenBasicDefaultThenBasicAuthenticationFilterPresent() {
    this.infra.register(SecurityConfigBasicDefault.class).autowire();
    List<Filter> filters = this.filterChainProxy.getFilters("/");
    assertThat(filters).extracting("class").contains(BasicAuthenticationFilter.class);
  }

  @Test
  public void filterChainWhenCustomFilterThenCustomFilterPresent() {
    this.infra.register(SecurityConfigCustom.class).autowire();
    List<Filter> filters = this.filterChainProxy.getFilters("/");
    assertThat(filters).extracting("class").contains(SecurityConfigCustom.MyBasicAuthenticationFilter.class);
    assertThat(filters).extracting("class").doesNotContain(BasicAuthenticationFilter.class);
  }

  @Test
  public void requestWhenDisableThenNoWwwAuthenticateHeader() throws Exception {
    this.infra.register(SecurityConfigDisable.class).autowire();
    this.mvc.perform(get("/")).andExpect(header().doesNotExist(HttpHeaders.WWW_AUTHENTICATE));
  }

  @Test
  public void filterChainWhenIncorrectThenBothFiltersPresent() {
    this.infra.register(SecurityConfigIncorrect.class).autowire();
    List<Filter> filters = this.filterChainProxy.getFilters("/");
    assertThat(filters).extracting("class").contains(BasicAuthenticationFilter.class);
    assertThat(filters).extracting("class").contains(SecurityConfigIncorrect.MyBasicAuthenticationFilter.class);
  }

  @Configuration
  @EnableWebSecurity
  static class SecurityConfigBasicDefault {

    // tag::basic-default[]
    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http
              .httpBasic(Customizer.withDefaults());
      // ...

      return http.build();
    }
    // end::basic-default[]

  }

  @Configuration
  @EnableWebSecurity
  static class SecurityConfigCustom {

    // tag::custom-filter[]
    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      MyBasicAuthenticationFilter basic = new MyBasicAuthenticationFilter();
      // ... configure

      http
              // ...
              .addFilterAt(basic, BasicAuthenticationFilter.class);

      return http.build();
    }
    // end::custom-filter[]

    static class MyBasicAuthenticationFilter implements Filter {

      @Override
      public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
        chain.doFilter(request);
      }

    }

  }

  @Configuration
  @EnableWebSecurity
  static class SecurityConfigDisable {

    // tag::disable[]
    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http
              .httpBasic((basic) -> basic.disable());
      // ...

      return http.build();
    }
    // end::disable[]

  }

  @Configuration
  @EnableWebSecurity
  static class SecurityConfigIncorrect {

    // tag::incorrect[]
    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      MyBasicAuthenticationFilter basic = new MyBasicAuthenticationFilter();
      // ... configure

      http
              .httpBasic(Customizer.withDefaults())
              // ... on no! BasicAuthenticationFilter is added twice!
              .addFilterAt(basic, BasicAuthenticationFilter.class);

      return http.build();
    }
    // end::incorrect[]

    static class MyBasicAuthenticationFilter implements Filter {

      @Override
      public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
        chain.doFilter(request);
      }

    }

  }

  @Configuration
  static class UserDetailsConfig {

    @Bean
    InMemoryUserDetailsManager userDetailsManager() {
      return new InMemoryUserDetailsManager(User.withDefaultPasswordEncoder()
              .username("user")
              .password("password")
              .roles("USER")
              .build());
    }

  }

}
