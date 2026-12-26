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

package infra.security.config.http.customconfigurer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Properties;

import infra.beans.factory.annotation.Autowired;
import infra.context.ConfigurableApplicationContext;
import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.support.PropertySourcesPlaceholderConfigurer;
import infra.security.config.Customizer;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 *
 */
public class CustomHttpSecurityConfigurerTests {

  @Autowired
  ConfigurableApplicationContext context;

  @Autowired
  FilterChainProxy infraSecurityFilterChain;

  MockRequest request;

  MockResponse response;

  MockFilterChain chain;

  @BeforeEach
  public void setup() {
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.chain = new MockFilterChain();
    this.request.setMethod("GET");
  }

  @AfterEach
  public void cleanup() {
    if (this.context != null) {
      this.context.close();
    }
  }

  @Test
  public void customConfiguerPermitAll() throws Exception {
    loadContext(Config.class);
    this.request.setRequestURI("/public/something");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(200);
  }

  @Test
  public void customConfiguerFormLogin() throws Exception {
    loadContext(Config.class);
    this.request.setRequestURI("/requires-authentication");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(this.response.getRedirectedUrl()).endsWith("/custom");
  }

  @Test
  public void customConfiguerCustomizeDisablesCsrf() throws Exception {
    loadContext(ConfigCustomize.class);
    this.request.setRequestURI("/public/something");
    this.request.setMethod("POST");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(200);
  }

  @Test
  public void customConfiguerCustomizeFormLogin() throws Exception {
    loadContext(ConfigCustomize.class);
    this.request.setRequestURI("/requires-authentication");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(this.response.getRedirectedUrl()).endsWith("/other");
  }

  private void loadContext(Class<?> clazz) {
    AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext(clazz);
    context.getAutowireCapableBeanFactory().autowireBean(this);
  }

  @Configuration
  @EnableWebSecurity
  static class Config {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.with(CustomConfigurer.customConfigurer(), (c) -> c.loginPage("/custom"))
					.build();
			// @formatter:on
    }

    @Bean
    static PropertySourcesPlaceholderConfigurer propertyPlaceholderConfigurer() {
      // Typically externalize this as a properties file
      Properties properties = new Properties();
      properties.setProperty("permitAllPattern", "/public/**");
      PropertySourcesPlaceholderConfigurer propertyPlaceholderConfigurer = new PropertySourcesPlaceholderConfigurer();
      propertyPlaceholderConfigurer.setProperties(properties);
      return propertyPlaceholderConfigurer;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ConfigCustomize {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.with(CustomConfigurer.customConfigurer(), Customizer.withDefaults())
				.csrf((csrf) -> csrf.disable())
				.formLogin((login) -> login
					.loginPage("/other"));
			return http.build();
			// @formatter:on
    }

    @Bean
    static PropertySourcesPlaceholderConfigurer propertyPlaceholderConfigurer() {
      // Typically externalize this as a properties file
      Properties properties = new Properties();
      properties.setProperty("permitAllPattern", "/public/**");
      PropertySourcesPlaceholderConfigurer propertyPlaceholderConfigurer = new PropertySourcesPlaceholderConfigurer();
      propertyPlaceholderConfigurer.setProperties(properties);
      return propertyPlaceholderConfigurer;
    }

  }

}
