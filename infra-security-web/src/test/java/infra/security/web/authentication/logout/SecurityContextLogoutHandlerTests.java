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

package infra.security.web.authentication.logout;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.test.util.ReflectionTestUtils;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 */
public class SecurityContextLogoutHandlerTests {

  private MockRequest request;

  private MockResponse response;

  private SecurityContextLogoutHandler handler;

  @BeforeEach
  public void setUp() {
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.handler = new SecurityContextLogoutHandler();
    SecurityContext context = SecurityContextHolder.createEmptyContext();
    context.setAuthentication(
            new TestingAuthenticationToken("user", "password", AuthorityUtils.createAuthorityList("ROLE_USER")));
    SecurityContextHolder.setContext(context);
  }

  @AfterEach
  public void tearDown() {
    SecurityContextHolder.clearContext();
  }

  // SEC-2025
  @Test
  public void clearsAuthentication() {
    SecurityContext beforeContext = SecurityContextHolder.getContext();
    this.handler.logout(new MockServerHttpExchange(request, response), SecurityContextHolder.getContext().getAuthentication());
    assertThat(beforeContext.getAuthentication()).isNull();
  }

  @Test
  public void disableClearsAuthentication() {
    this.handler.setClearAuthentication(false);
    SecurityContext beforeContext = SecurityContextHolder.getContext();
    Authentication beforeAuthentication = beforeContext.getAuthentication();
    this.handler.logout(new MockServerHttpExchange(request, response), SecurityContextHolder.getContext().getAuthentication());
    assertThat(beforeContext.getAuthentication()).isNotNull();
    assertThat(beforeContext.getAuthentication()).isSameAs(beforeAuthentication);
  }

  @Test
  public void logoutWhenSecurityContextRepositoryThenSaveEmptyContext() {
    SecurityContextRepository repository = mock(SecurityContextRepository.class);
    this.handler.setSecurityContextRepository(repository);
    this.handler.logout(new MockServerHttpExchange(request, response), SecurityContextHolder.getContext().getAuthentication());
    verify(repository).saveContext(eq(SecurityContextHolder.createEmptyContext()), any());
  }

  @Test
  public void logoutWhenClearAuthenticationFalseThenSaveEmptyContext() {
    SecurityContextRepository repository = mock(SecurityContextRepository.class);
    this.handler.setSecurityContextRepository(repository);
    this.handler.setClearAuthentication(false);
    this.handler.logout(new MockServerHttpExchange(request, response), SecurityContextHolder.getContext().getAuthentication());
    verify(repository).saveContext(eq(SecurityContextHolder.createEmptyContext()), any());
  }

  @Test
  public void constructorWhenDefaultSecurityContextRepositoryThenHttpSessionSecurityContextRepository() {
    SecurityContextRepository securityContextRepository = (SecurityContextRepository) ReflectionTestUtils
            .getField(this.handler, "securityContextRepository");
    assertThat(securityContextRepository).isInstanceOf(HttpSessionSecurityContextRepository.class);
  }

  @Test
  public void setSecurityContextRepositoryWhenNullThenException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> this.handler.setSecurityContextRepository(null))
            .withMessage("securityContextRepository is required");
  }

}
