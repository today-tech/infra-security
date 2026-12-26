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

package infra.security.config.annotation.sec2758;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.BeansException;
import infra.beans.factory.InitializationBeanPostProcessor;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.core.Ordered;
import infra.core.PriorityOrdered;
import infra.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import infra.security.access.prepost.PreAuthorize;
import infra.security.config.annotation.method.configuration.EnableMethodSecurity;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.test.context.annotation.SecurityTestExecutionListeners;
import infra.security.test.context.support.WithMockUser;
import infra.security.web.SecurityFilterChain;
import infra.security.web.access.expression.DefaultHttpSecurityExpressionHandler;
import infra.security.web.access.expression.WebExpressionAuthorizationManager;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.web.mock.MockMvc;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import jakarta.annotation.security.RolesAllowed;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * @author Josh Cummings
 *
 */
@ExtendWith({ InfraExtension.class, InfraTestContextExtension.class })
@SecurityTestExecutionListeners
public class Sec2758Tests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Autowired(required = false)
  Service service;

  @WithMockUser(authorities = "CUSTOM")
  @Test
  public void requestWhenNullifyingRolePrefixThenPassivityRestored() throws Exception {
    this.spring.register(SecurityConfig.class).autowire();
    this.mvc.perform(get("/")).andExpect(status().isOk());
  }

  @WithMockUser(authorities = "CUSTOM")
  @Test
  public void methodSecurityWhenNullifyingRolePrefixThenPassivityRestored() {
    this.spring.register(SecurityConfig.class).autowire();
    this.service.doJsr250();
    this.service.doPreAuthorize();
  }

  @Configuration
  @EnableWebSecurity
  @EnableMethodSecurity(prePostEnabled = true, jsr250Enabled = true)
  static class SecurityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, WebExpressionAuthorizationManager.Builder authz)
            throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().access(authz.expression("hasAnyRole('CUSTOM')"))
				);
			return http.build();
			// @formatter:on
    }

    @Bean
    Service service() {
      return new Service();
    }

    @Bean
    static DefaultRolesPrefixPostProcessor defaultRolesPrefixPostProcessor() {
      return new DefaultRolesPrefixPostProcessor();
    }

    @Bean
    static WebExpressionAuthorizationManager.Builder authz(DefaultHttpSecurityExpressionHandler expressionHandler) {
      return WebExpressionAuthorizationManager.withExpressionHandler(expressionHandler);
    }

    @Bean
    static DefaultHttpSecurityExpressionHandler expressionHandler() {
      return new DefaultHttpSecurityExpressionHandler();
    }

    @RestController
    static class RootController {

      @GetMapping("/")
      String ok() {
        return "ok";
      }

    }

  }

  static class Service {

    @PreAuthorize("hasRole('CUSTOM')")
    void doPreAuthorize() {
    }

    @RolesAllowed("CUSTOM")
    void doJsr250() {
    }

  }

  static class DefaultRolesPrefixPostProcessor implements InitializationBeanPostProcessor, PriorityOrdered {

    @Override
    public Object postProcessAfterInitialization(Object bean, String beanName) throws BeansException {
      if (bean instanceof DefaultMethodSecurityExpressionHandler) {
        ((DefaultMethodSecurityExpressionHandler) bean).setDefaultRolePrefix(null);
      }
      if (bean instanceof DefaultHttpSecurityExpressionHandler http) {
        http.setDefaultRolePrefix("");
      }
      return bean;
    }

    @Override
    public Object postProcessBeforeInitialization(Object bean, String beanName) throws BeansException {
      return bean;
    }

    @Override
    public int getOrder() {
      return Ordered.HIGHEST_PRECEDENCE;
    }

  }

}
