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

package infra.security.config.method;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;
import infra.security.access.AccessDeniedException;
import infra.security.authentication.AuthenticationCredentialsNotFoundException;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.config.annotation.method.configuration.EnableMethodSecurity;
import infra.security.config.method.annotation.BusinessService;
import infra.security.config.method.annotation.Jsr250BusinessServiceImpl;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContextHolder;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Luke Taylor
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration
public class Jsr250MethodSecurityTests {

  @Autowired
  private BusinessService target;

  @Configuration(proxyBeanMethods = false)
  @EnableMethodSecurity(prePostEnabled = false, jsr250Enabled = true)
  @Import(Jsr250BusinessServiceImpl.class)
  static class Config {
  }

  @AfterEach
  public void clearContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void targetShouldPreventProtectedMethodInvocationWithNoContext() {
    assertThatExceptionOfType(AuthenticationCredentialsNotFoundException.class)
            .isThrownBy(() -> this.target.someUserMethod1());
  }

  @Test
  public void permitAllShouldBeDefaultAttribute() {
    UsernamePasswordAuthenticationToken token = UsernamePasswordAuthenticationToken.authenticated("Test",
            "Password", AuthorityUtils.createAuthorityList("ROLE_USER"));
    SecurityContextHolder.getContext().setAuthentication(token);
    this.target.someOther(0);
  }

  @Test
  public void targetShouldAllowProtectedMethodInvocationWithCorrectRole() {
    UsernamePasswordAuthenticationToken token = UsernamePasswordAuthenticationToken.authenticated("Test",
            "Password", AuthorityUtils.createAuthorityList("ROLE_USER"));
    SecurityContextHolder.getContext().setAuthentication(token);
    this.target.someUserMethod1();
  }

  @Test
  public void targetShouldPreventProtectedMethodInvocationWithIncorrectRole() {
    UsernamePasswordAuthenticationToken token = UsernamePasswordAuthenticationToken.authenticated("Test",
            "Password", AuthorityUtils.createAuthorityList("ROLE_SOMEOTHERROLE"));
    SecurityContextHolder.getContext().setAuthentication(token);
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.target::someAdminMethod);
  }

  @Test
  public void hasAnyRoleAddsDefaultPrefix() {
    UsernamePasswordAuthenticationToken token = UsernamePasswordAuthenticationToken.authenticated("Test",
            "Password", AuthorityUtils.createAuthorityList("ROLE_USER"));
    SecurityContextHolder.getContext().setAuthentication(token);
    this.target.rolesAllowedUser();
  }

}
