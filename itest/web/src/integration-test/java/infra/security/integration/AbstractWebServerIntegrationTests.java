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

package infra.security.integration;

import org.junit.jupiter.api.AfterEach;

import infra.context.ConfigurableApplicationContext;
import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.itest.web.TestController;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.test.web.mock.setup.SecurityMockMvcConfigurers.infraSecurity;

/**
 * Builds a MockMvc instance with the application's MVC and security configuration.
 *
 * @author Luke Taylor
 */
public abstract class AbstractWebServerIntegrationTests {

  protected ConfigurableApplicationContext context;

  @AfterEach
  public void close() {
    if (this.context != null) {
      this.context.close();
    }
  }

  protected final MockMvc createMockMvc(Class<?> securityConfig) {
    if (this.context != null) {
      throw new IllegalStateException("context is already loaded");
    }

    this.context = new AnnotationConfigApplicationContext(WebConfig.class, securityConfig);

    // @formatter:off
		return MockMvcBuilders.webAppContextSetup(this.context)
				.apply(infraSecurity())
				.build();
		// @formatter:on
  }

  @Configuration(proxyBeanMethods = false)
  @EnableWebMvc
  @EnableWebSecurity
  @Import(TestController.class)
  static class WebConfig {

    @Bean
    UserDetailsService users() {
      return new InMemoryUserDetailsManager(
              User.withUsername("johnc").password("{noop}johncspassword").roles("USER", "JAZZ", "SAXOPHONIST").build(),
              User.withUsername("jimi").password("{noop}jimispassword").roles("USER", "ROCK", "GUITARIST").build());
    }

  }

}
