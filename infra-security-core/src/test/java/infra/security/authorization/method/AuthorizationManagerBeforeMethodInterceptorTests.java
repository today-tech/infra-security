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

package infra.security.authorization.method;

import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.Test;
import infra.aop.Pointcut;

import java.util.function.Supplier;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authorization.AuthenticatedAuthorizationManager;
import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationDeniedException;
import infra.security.authorization.AuthorizationEventPublisher;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.AuthorizationResult;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link AuthorizationManagerBeforeMethodInterceptor}.
 *
 * @author Evgeniy Cheban
 * @author Gengwu Zhao
 */
public class AuthorizationManagerBeforeMethodInterceptorTests {

  @Test
  public void instantiateWhenMethodMatcherNullThenException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new AuthorizationManagerBeforeMethodInterceptor(null, mock(AuthorizationManager.class)))
            .withMessage("pointcut is required");
  }

  @Test
  public void instantiateWhenAuthorizationManagerNullThenException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new AuthorizationManagerBeforeMethodInterceptor(mock(Pointcut.class), null))
            .withMessage("authorizationManager is required");
  }

  @Test
  public void beforeWhenMockAuthorizationManagerThenCheck() throws Throwable {
    MethodInvocation mockMethodInvocation = mock(MethodInvocation.class);
    AuthorizationManager<MethodInvocation> mockAuthorizationManager = mock(AuthorizationManager.class);
    AuthorizationManagerBeforeMethodInterceptor advice = new AuthorizationManagerBeforeMethodInterceptor(
            Pointcut.TRUE, mockAuthorizationManager);
    advice.invoke(mockMethodInvocation);
    verify(mockAuthorizationManager).authorize(any(Supplier.class), eq(mockMethodInvocation));
  }

  @Test
  public void beforeWhenMockSecurityContextHolderStrategyThenUses() throws Throwable {
    Authentication authentication = new TestingAuthenticationToken("user", "password",
            AuthorityUtils.createAuthorityList("authority"));
    SecurityContextHolderStrategy strategy = mockSecurityContextHolderStrategy(
            new SecurityContextImpl(authentication));
    MethodInvocation invocation = mock(MethodInvocation.class);
    AuthorizationManager<MethodInvocation> authorizationManager = AuthenticatedAuthorizationManager.authenticated();
    AuthorizationManagerBeforeMethodInterceptor advice = new AuthorizationManagerBeforeMethodInterceptor(
            Pointcut.TRUE, authorizationManager);
    advice.setSecurityContextHolderStrategy(strategy);
    advice.invoke(invocation);
    verify(strategy).getContext();
  }

  // gh-12877
  @Test
  public void beforeWhenStaticSecurityContextHolderStrategyAfterConstructorThenUses() throws Throwable {

    Authentication authentication = new TestingAuthenticationToken("john", "password",
            AuthorityUtils.createAuthorityList("authority"));
    SecurityContextHolderStrategy strategy = mockSecurityContextHolderStrategy(
            new SecurityContextImpl(authentication));
    MethodInvocation invocation = mock(MethodInvocation.class);
    AuthorizationManager<MethodInvocation> authorizationManager = AuthenticatedAuthorizationManager.authenticated();
    AuthorizationManagerBeforeMethodInterceptor advice = new AuthorizationManagerBeforeMethodInterceptor(
            Pointcut.TRUE, authorizationManager);
    SecurityContextHolderStrategy saved = SecurityContextHolder.getContextHolderStrategy();
    SecurityContextHolder.setContextHolderStrategy(strategy);
    advice.invoke(invocation);
    verify(strategy).getContext();
    SecurityContextHolder.setContextHolderStrategy(saved);
  }

  @Test
  public void configureWhenAuthorizationEventPublisherIsNullThenIllegalArgument() {
    AuthorizationManagerBeforeMethodInterceptor advice = new AuthorizationManagerBeforeMethodInterceptor(
            Pointcut.TRUE, AuthenticatedAuthorizationManager.authenticated());
    assertThatIllegalArgumentException().isThrownBy(() -> advice.setAuthorizationEventPublisher(null))
            .withMessage("eventPublisher is required");
  }

  @Test
  public void invokeWhenAuthorizationEventPublisherThenUses() throws Throwable {
    AuthorizationManagerBeforeMethodInterceptor advice = new AuthorizationManagerBeforeMethodInterceptor(
            Pointcut.TRUE, AuthenticatedAuthorizationManager.authenticated());
    AuthorizationEventPublisher eventPublisher = mock(AuthorizationEventPublisher.class);
    advice.setAuthorizationEventPublisher(eventPublisher);

    SecurityContext securityContext = new SecurityContextImpl();
    securityContext.setAuthentication(new TestingAuthenticationToken("user", "password", "ROLE_USER"));
    SecurityContextHolder.setContext(securityContext);

    MethodInvocation mockMethodInvocation = mock(MethodInvocation.class);
    MethodInvocationResult result = new MethodInvocationResult(mockMethodInvocation, new Object());
    given(mockMethodInvocation.proceed()).willReturn(result.getResult());

    advice.invoke(mockMethodInvocation);
    verify(eventPublisher).publishAuthorizationEvent(any(Supplier.class), any(MethodInvocation.class),
            any(AuthorizationDecision.class));
  }

  @Test
  public void invokeWhenCustomAuthorizationDeniedExceptionThenThrows() {
    AuthorizationManager<MethodInvocation> manager = mock(AuthorizationManager.class);
    given(manager.authorize(any(), any()))
            .willThrow(new MyAuthzDeniedException("denied", new AuthorizationDecision(false)));
    AuthorizationManagerBeforeMethodInterceptor advice = new AuthorizationManagerBeforeMethodInterceptor(
            Pointcut.TRUE, manager);
    assertThatExceptionOfType(MyAuthzDeniedException.class).isThrownBy(() -> advice.invoke(null));
  }

  private SecurityContextHolderStrategy mockSecurityContextHolderStrategy(SecurityContextImpl securityContextImpl) {

    SecurityContextHolderStrategy strategy = mock(SecurityContextHolderStrategy.class);
    given(strategy.getContext()).willReturn(securityContextImpl);
    return strategy;
  }

  static class MyAuthzDeniedException extends AuthorizationDeniedException {

    MyAuthzDeniedException(String msg, AuthorizationResult authorizationResult) {
      super(msg, authorizationResult);
    }

  }

}
