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

package infra.security.aot.hint;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.stream.Stream;

import infra.aot.hint.MemberCategory;
import infra.aot.hint.RuntimeHints;
import infra.aot.hint.RuntimeHintsRegistrar;
import infra.aot.hint.TypeReference;
import infra.aot.hint.predicate.RuntimeHintsPredicates;
import infra.security.access.expression.SecurityExpressionOperations;
import infra.security.access.expression.SecurityExpressionRoot;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.authentication.AccountExpiredException;
import infra.security.authentication.AuthenticationServiceException;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.CredentialsExpiredException;
import infra.security.authentication.DisabledException;
import infra.security.authentication.LockedException;
import infra.security.authentication.ProviderNotFoundException;
import infra.security.authentication.event.AbstractAuthenticationEvent;
import infra.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import infra.security.authentication.event.AuthenticationFailureCredentialsExpiredEvent;
import infra.security.authentication.event.AuthenticationFailureDisabledEvent;
import infra.security.authentication.event.AuthenticationFailureExpiredEvent;
import infra.security.authentication.event.AuthenticationFailureLockedEvent;
import infra.security.authentication.event.AuthenticationFailureProviderNotFoundEvent;
import infra.security.authentication.event.AuthenticationFailureProxyUntrustedEvent;
import infra.security.authentication.event.AuthenticationFailureServiceExceptionEvent;
import infra.security.core.AuthenticationException;
import infra.security.core.context.SecurityContextImpl;
import infra.security.core.userdetails.UsernameNotFoundException;
import infra.util.ClassUtils;
import infra.util.InfraStrategies;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link CoreSecurityRuntimeHints}
 *
 * @author Marcus Da Coregio
 */
class CoreSecurityRuntimeHintsTests {

  private final RuntimeHints hints = new RuntimeHints();

  @BeforeEach
  void setup() {
    InfraStrategies.forResourceLocation("META-INF/config/aot.factories")
            .load(RuntimeHintsRegistrar.class)
            .forEach((registrar) -> registrar.registerHints(this.hints, ClassUtils.getDefaultClassLoader()));
  }

  @Test
  void infraSecurityMessagesBundleHasHints() {
    assertThat(RuntimeHintsPredicates.resource().forBundle("infra.security.messages"))
            .accepts(this.hints);
  }

  @Test
  void securityExpressionOperationsHasHints() {
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(SecurityExpressionOperations.class)
            .withMemberCategories(MemberCategory.ACCESS_DECLARED_FIELDS, MemberCategory.INVOKE_DECLARED_METHODS))
            .accepts(this.hints);
  }

  @Test
  void securityExpressionRootHasHints() {
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(SecurityExpressionRoot.class)
            .withMemberCategories(MemberCategory.ACCESS_DECLARED_FIELDS, MemberCategory.INVOKE_DECLARED_METHODS))
            .accepts(this.hints);
  }

  @ParameterizedTest
  @MethodSource("getAuthenticationEvents")
  void exceptionEventsHasHints(Class<? extends AbstractAuthenticationEvent> event) {
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(event)
            .withMemberCategory(MemberCategory.INVOKE_DECLARED_CONSTRUCTORS)).accepts(this.hints);
  }

  @Test
  void methodSecurityExpressionRootHasHints() {
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(TypeReference
                    .of("infra.security.access.expression.method.MethodSecurityExpressionRoot"))
            .withMemberCategories(MemberCategory.INVOKE_PUBLIC_METHODS)).accepts(this.hints);
  }

  @Test
  void abstractAuthenticationTokenHasHints() {
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(AbstractAuthenticationToken.class)
            .withMemberCategories(MemberCategory.INVOKE_PUBLIC_METHODS)).accepts(this.hints);
  }

  private static Stream<Class<? extends AbstractAuthenticationEvent>> getAuthenticationEvents() {
    return Stream.of(AuthenticationFailureBadCredentialsEvent.class,
            AuthenticationFailureCredentialsExpiredEvent.class, AuthenticationFailureDisabledEvent.class,
            AuthenticationFailureExpiredEvent.class, AuthenticationFailureLockedEvent.class,
            AuthenticationFailureProviderNotFoundEvent.class, AuthenticationFailureProxyUntrustedEvent.class,
            AuthenticationFailureServiceExceptionEvent.class);
  }

  @ParameterizedTest
  @MethodSource("getAuthenticationExceptions")
  void exceptionHasHints(Class<? extends AuthenticationException> exception) {
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(exception)
            .withMemberCategory(MemberCategory.INVOKE_DECLARED_CONSTRUCTORS)).accepts(this.hints);
  }

  private static Stream<Class<? extends AuthenticationException>> getAuthenticationExceptions() {
    return Stream.of(AuthenticationServiceException.class, AccountExpiredException.class,
            BadCredentialsException.class, CredentialsExpiredException.class, DisabledException.class,
            LockedException.class, UsernameNotFoundException.class, ProviderNotFoundException.class);
  }

  @Test
  void defaultJdbcSchemaFileHasHints() {
    assertThat(RuntimeHintsPredicates.resource()
            .forResource("infra/security/core/userdetails/jdbc/users.ddl")).accepts(this.hints);
  }

  @Test
  void securityContextHasHints() {
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(SecurityContextImpl.class)
            .withMemberCategories(MemberCategory.INVOKE_PUBLIC_METHODS)).accepts(this.hints);
  }

}
