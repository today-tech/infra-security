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

import infra.context.ConfigurableApplicationContext;
import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.web.SecurityFilterChain;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 *
 */
public class CsrfConfigurerNoWebMvcTests {

  ConfigurableApplicationContext context;

  @AfterEach
  public void teardown() {
    if (this.context != null) {
      this.context.close();
    }
  }

  @Test
  public void missingDispatcherServletPreventsCsrfRequestDataValueProcessor() {
    loadContext(EnableWebConfig.class);
    assertThat(this.context.containsBeanDefinition("requestDataValueProcessor")).isTrue();
  }

  @Test
  public void findDispatcherServletPreventsCsrfRequestDataValueProcessor() {
    loadContext(EnableWebMvcConfig.class);
    assertThat(this.context.containsBeanDefinition("requestDataValueProcessor")).isTrue();
  }

  @Test
  public void overrideCsrfRequestDataValueProcessor() {
    loadContext(EnableWebOverrideRequestDataConfig.class);
  }

  private void loadContext(Class<?> configs) {
    AnnotationConfigApplicationContext annotationConfigApplicationContext = new AnnotationConfigApplicationContext();
    annotationConfigApplicationContext.register(configs);
    annotationConfigApplicationContext.refresh();
    this.context = annotationConfigApplicationContext;
  }

  @Configuration
  @EnableWebSecurity
  static class EnableWebConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class EnableWebOverrideRequestDataConfig {

  }

  @Configuration
  @EnableWebSecurity
  static class EnableWebMvcConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

  }

}
