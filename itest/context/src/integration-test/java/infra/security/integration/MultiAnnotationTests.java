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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import infra.beans.factory.annotation.Autowired;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;

import infra.security.access.AccessDeniedException;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.context.SecurityContextHolder;
import infra.security.integration.multiannotation.MultiAnnotationService;
import infra.security.integration.multiannotation.PreAuthorizeService;
import infra.security.integration.multiannotation.SecuredService;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Luke Taylor
 */
@ContextConfiguration(locations = { "/multi-sec-annotation-app-context.xml" })
@ExtendWith(InfraExtension.class)
public class MultiAnnotationTests {

  private final TestingAuthenticationToken joe_a = new TestingAuthenticationToken("joe", "pass", "ROLE_A");

  private final TestingAuthenticationToken joe_b = new TestingAuthenticationToken("joe", "pass", "ROLE_B");

  @Autowired
  MultiAnnotationService service;

  @Autowired
  PreAuthorizeService preService;

  @Autowired
  SecuredService secService;

  @AfterEach
  @BeforeEach
  public void clearContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void preAuthorizeDeniedIsDenied() {
    SecurityContextHolder.getContext().setAuthentication(this.joe_a);
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.service::preAuthorizeDenyAllMethod);
  }

  @Test
  public void preAuthorizeRoleAIsDeniedIfRoleMissing() {
    SecurityContextHolder.getContext().setAuthentication(this.joe_b);
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.service::preAuthorizeHasRoleAMethod);
  }

  @Test
  public void preAuthorizeRoleAIsAllowedIfRolePresent() {
    SecurityContextHolder.getContext().setAuthentication(this.joe_a);
    this.service.preAuthorizeHasRoleAMethod();
  }

  @Test
  public void securedAnonymousIsAllowed() {
    SecurityContextHolder.getContext().setAuthentication(this.joe_a);
    this.service.securedAnonymousMethod();
  }

  @Test
  public void securedRoleAIsDeniedIfRoleMissing() {
    SecurityContextHolder.getContext().setAuthentication(this.joe_b);
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.service::securedRoleAMethod);
  }

  @Test
  public void securedRoleAIsAllowedIfRolePresent() {
    SecurityContextHolder.getContext().setAuthentication(this.joe_a);
    this.service.securedRoleAMethod();
  }

  @Test
  public void preAuthorizedOnlyServiceDeniesIfRoleMissing() {
    SecurityContextHolder.getContext().setAuthentication(this.joe_b);
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.preService::preAuthorizedMethod);
  }

  @Test
  public void securedOnlyRoleAServiceDeniesIfRoleMissing() {
    SecurityContextHolder.getContext().setAuthentication(this.joe_b);
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.secService::securedMethod);
  }

}
