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

import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.stream.Stream;

import infra.aot.hint.MemberCategory;
import infra.aot.hint.RuntimeHints;
import infra.aot.hint.RuntimeHintsRegistrar;
import infra.aot.hint.TypeReference;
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
import infra.security.authentication.RememberMeAuthenticationToken;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import infra.security.authentication.event.AuthenticationFailureCredentialsExpiredEvent;
import infra.security.authentication.event.AuthenticationFailureDisabledEvent;
import infra.security.authentication.event.AuthenticationFailureExpiredEvent;
import infra.security.authentication.event.AuthenticationFailureLockedEvent;
import infra.security.authentication.event.AuthenticationFailureProviderNotFoundEvent;
import infra.security.authentication.event.AuthenticationFailureProxyUntrustedEvent;
import infra.security.authentication.event.AuthenticationFailureServiceExceptionEvent;
import infra.security.authentication.ott.OneTimeTokenAuthentication;
import infra.security.core.context.SecurityContextImpl;
import infra.security.core.userdetails.UsernameNotFoundException;
import infra.security.core.userdetails.jdbc.JdbcDaoImpl;

/**
 * {@link RuntimeHintsRegistrar} for core classes
 *
 * @author Marcus Da Coregio
 */
class CoreSecurityRuntimeHints implements RuntimeHintsRegistrar {

  @Override
  public void registerHints(RuntimeHints hints, @Nullable ClassLoader classLoader) {
    registerExceptionEventsHints(hints);
    registerExpressionEvaluationHints(hints);
    registerMethodSecurityHints(hints);
    registerAdditionalAuthenticationTypes(hints);
    hints.resources().registerResourceBundle("infra.security.messages");
    registerDefaultJdbcSchemaFileHint(hints);
    registerSecurityContextHints(hints);
  }

  private void registerMethodSecurityHints(RuntimeHints hints) {
    hints.reflection()
            .registerType(
                    TypeReference
                            .of("infra.security.access.expression.method.MethodSecurityExpressionRoot"),
                    (builder) -> builder.withMembers(MemberCategory.INVOKE_PUBLIC_METHODS));
    hints.reflection()
            .registerType(AbstractAuthenticationToken.class,
                    (builder) -> builder.withMembers(MemberCategory.INVOKE_PUBLIC_METHODS));
  }

  private void registerExpressionEvaluationHints(RuntimeHints hints) {
    hints.reflection()
            .registerTypes(
                    List.of(TypeReference.of(SecurityExpressionOperations.class),
                            TypeReference.of(SecurityExpressionRoot.class)),
                    (builder) -> builder.withMembers(MemberCategory.ACCESS_DECLARED_FIELDS,
                            MemberCategory.INVOKE_DECLARED_METHODS));
  }

  private void registerExceptionEventsHints(RuntimeHints hints) {
    hints.reflection()
            .registerTypes(getDefaultAuthenticationExceptionEventPublisherTypes(),
                    (builder) -> builder.withMembers(MemberCategory.INVOKE_DECLARED_CONSTRUCTORS));
  }

  private List<TypeReference> getDefaultAuthenticationExceptionEventPublisherTypes() {
    return Stream
            .of(AuthenticationFailureBadCredentialsEvent.class, AuthenticationFailureCredentialsExpiredEvent.class,
                    AuthenticationFailureDisabledEvent.class, AuthenticationFailureExpiredEvent.class,
                    AuthenticationFailureLockedEvent.class, AuthenticationFailureProviderNotFoundEvent.class,
                    AuthenticationFailureProxyUntrustedEvent.class, AuthenticationFailureServiceExceptionEvent.class,
                    AuthenticationServiceException.class, AccountExpiredException.class, BadCredentialsException.class,
                    CredentialsExpiredException.class, DisabledException.class, LockedException.class,
                    UsernameNotFoundException.class, ProviderNotFoundException.class)
            .map(TypeReference::of)
            .toList();
  }

  private void registerDefaultJdbcSchemaFileHint(RuntimeHints hints) {
    hints.resources().registerPattern(JdbcDaoImpl.DEFAULT_USER_SCHEMA_DDL_LOCATION);
  }

  private void registerSecurityContextHints(RuntimeHints hints) {
    hints.reflection()
            .registerType(SecurityContextImpl.class,
                    (builder) -> builder.withMembers(MemberCategory.INVOKE_PUBLIC_METHODS));
  }

  private void registerAdditionalAuthenticationTypes(RuntimeHints hints) {
    // RememberMeAuthenticationToken can be stored in the HTTP session and
    // deserialized via Jackson (RememberMeAuthenticationTokenMixin exists for both
    // Jackson 2 and 3), so it needs reflection hints in all native image scenarios.
    Stream
            .of(RememberMeAuthenticationToken.class, OneTimeTokenAuthentication.class,
                    UsernamePasswordAuthenticationToken.class)
            .map(TypeReference::of)
            .forEach((it) -> hints.reflection()
                    .registerType(it, (builder) -> builder.withMembers(MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
                            MemberCategory.INVOKE_DECLARED_METHODS, MemberCategory.ACCESS_DECLARED_FIELDS)));
  }

}
