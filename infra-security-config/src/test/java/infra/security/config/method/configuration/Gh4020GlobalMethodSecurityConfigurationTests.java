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

package infra.security.config.method.configuration;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.access.PermissionEvaluator;
import infra.security.access.hierarchicalroles.RoleHierarchy;
import infra.security.access.prepost.PreAuthorize;
import infra.security.authentication.AuthenticationCredentialsNotFoundException;
import infra.security.authentication.AuthenticationTrustResolver;
import infra.security.config.annotation.method.configuration.EnableMethodSecurity;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.Mockito.mock;

/**
 * @author Rob Winch
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration
public class Gh4020GlobalMethodSecurityConfigurationTests {

  @Autowired
  DenyAllService denyAll;

  // gh-4020
  @Test
  public void denyAll() {
    assertThatExceptionOfType(AuthenticationCredentialsNotFoundException.class).isThrownBy(this.denyAll::denyAll);
  }

  @Configuration
  @EnableMethodSecurity(prePostEnabled = true)
  static class SecurityConfig {

    @Bean
    PermissionEvaluator permissionEvaluator() {
      return mock(PermissionEvaluator.class);
    }

    @Bean
    RoleHierarchy RoleHierarchy() {
      return mock(RoleHierarchy.class);
    }

    @Bean
    AuthenticationTrustResolver trustResolver() {
      return mock(AuthenticationTrustResolver.class);
    }

    @Autowired
    DenyAllService denyAll;

  }

  @Configuration
  static class ServiceConfig {

    @Bean
    DenyAllService denyAllService() {
      return new DenyAllService();
    }

  }

  @PreAuthorize("denyAll")
  static class DenyAllService {

    void denyAll() {
    }

  }

}
