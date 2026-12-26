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

import org.aopalliance.aop.Advice;
import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.jspecify.annotations.Nullable;

import java.util.function.Supplier;

import infra.aop.Pointcut;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.access.AccessDeniedException;
import infra.security.access.annotation.Secured;
import infra.security.access.prepost.PreAuthorize;
import infra.security.authentication.AuthenticationCredentialsNotFoundException;
import infra.security.authorization.AuthorizationDeniedException;
import infra.security.authorization.AuthorizationEventPublisher;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.AuthorizationResult;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.util.Assert;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;

/**
 * A {@link MethodInterceptor} which uses a {@link AuthorizationManager} to determine if
 * an {@link Authentication} may invoke the given {@link MethodInvocation}
 *
 * @author Evgeniy Cheban
 * @author Josh Cummings
 */
public final class AuthorizationManagerBeforeMethodInterceptor implements AuthorizationAdvisor {

  private Supplier<SecurityContextHolderStrategy> securityContextHolderStrategy = SecurityContextHolder::getContextHolderStrategy;

  private final Logger logger = LoggerFactory.getLogger(this.getClass());

  private final Pointcut pointcut;

  private final AuthorizationManager<MethodInvocation> authorizationManager;

  private final MethodAuthorizationDeniedHandler defaultHandler = new ThrowingMethodAuthorizationDeniedHandler();

  private int order = AuthorizationInterceptorsOrder.FIRST.getOrder();

  private AuthorizationEventPublisher eventPublisher = new NoOpAuthorizationEventPublisher();

  /**
   * Creates an instance.
   *
   * @param pointcut the {@link Pointcut} to use
   * @param authorizationManager the {@link AuthorizationManager} to use
   */
  public AuthorizationManagerBeforeMethodInterceptor(Pointcut pointcut,
          AuthorizationManager<MethodInvocation> authorizationManager) {
    Assert.notNull(pointcut, "pointcut is required");
    Assert.notNull(authorizationManager, "authorizationManager is required");
    this.pointcut = pointcut;
    this.authorizationManager = authorizationManager;
  }

  /**
   * Creates an interceptor for the {@link PreAuthorize} annotation
   *
   * @return the interceptor
   */
  public static AuthorizationManagerBeforeMethodInterceptor preAuthorize() {
    return preAuthorize(new PreAuthorizeAuthorizationManager());
  }

  /**
   * Creates an interceptor for the {@link PreAuthorize} annotation
   *
   * @param authorizationManager the {@link PreAuthorizeAuthorizationManager} to use
   * @return the interceptor
   */
  public static AuthorizationManagerBeforeMethodInterceptor preAuthorize(PreAuthorizeAuthorizationManager authorizationManager) {
    AuthorizationManagerBeforeMethodInterceptor interceptor = new AuthorizationManagerBeforeMethodInterceptor(
            AuthorizationMethodPointcuts.forAnnotations(PreAuthorize.class), authorizationManager);
    interceptor.setOrder(AuthorizationInterceptorsOrder.PRE_AUTHORIZE.getOrder());
    return interceptor;
  }

  /**
   * Creates an interceptor for the {@link PreAuthorize} annotation
   *
   * @param authorizationManager the {@link AuthorizationManager} to use
   * @return the interceptor
   */
  public static AuthorizationManagerBeforeMethodInterceptor preAuthorize(AuthorizationManager<MethodInvocation> authorizationManager) {
    AuthorizationManagerBeforeMethodInterceptor interceptor = new AuthorizationManagerBeforeMethodInterceptor(
            AuthorizationMethodPointcuts.forAnnotations(PreAuthorize.class), authorizationManager);
    interceptor.setOrder(AuthorizationInterceptorsOrder.PRE_AUTHORIZE.getOrder());
    return interceptor;
  }

  /**
   * Creates an interceptor for the {@link Secured} annotation
   *
   * @return the interceptor
   */
  public static AuthorizationManagerBeforeMethodInterceptor secured() {
    return secured(new SecuredAuthorizationManager());
  }

  /**
   * Creates an interceptor for the {@link Secured} annotation
   *
   * @param authorizationManager the {@link SecuredAuthorizationManager} to use
   * @return the interceptor
   */
  public static AuthorizationManagerBeforeMethodInterceptor secured(SecuredAuthorizationManager authorizationManager) {
    AuthorizationManagerBeforeMethodInterceptor interceptor = new AuthorizationManagerBeforeMethodInterceptor(
            AuthorizationMethodPointcuts.forAnnotations(Secured.class), authorizationManager);
    interceptor.setOrder(AuthorizationInterceptorsOrder.SECURED.getOrder());
    return interceptor;
  }

  /**
   * Creates an interceptor for the {@link Secured} annotation
   *
   * @param authorizationManager the {@link AuthorizationManager} to use
   * @return the interceptor
   */
  public static AuthorizationManagerBeforeMethodInterceptor secured(AuthorizationManager<MethodInvocation> authorizationManager) {
    AuthorizationManagerBeforeMethodInterceptor interceptor = new AuthorizationManagerBeforeMethodInterceptor(
            AuthorizationMethodPointcuts.forAnnotations(Secured.class), authorizationManager);
    interceptor.setOrder(AuthorizationInterceptorsOrder.SECURED.getOrder());
    return interceptor;
  }

  /**
   * Creates an interceptor for the JSR-250 annotations
   *
   * @return the interceptor
   */
  public static AuthorizationManagerBeforeMethodInterceptor jsr250() {
    return jsr250(new Jsr250AuthorizationManager());
  }

  /**
   * Creates an interceptor for the JSR-250 annotations
   *
   * @param authorizationManager the {@link Jsr250AuthorizationManager} to use
   * @return the interceptor
   */
  public static AuthorizationManagerBeforeMethodInterceptor jsr250(Jsr250AuthorizationManager authorizationManager) {
    AuthorizationManagerBeforeMethodInterceptor interceptor = new AuthorizationManagerBeforeMethodInterceptor(
            AuthorizationMethodPointcuts.forAnnotations(RolesAllowed.class, DenyAll.class, PermitAll.class), authorizationManager);
    interceptor.setOrder(AuthorizationInterceptorsOrder.JSR250.getOrder());
    return interceptor;
  }

  /**
   * Creates an interceptor for the JSR-250 annotations
   *
   * @param authorizationManager the {@link AuthorizationManager} to use
   * @return the interceptor
   */
  public static AuthorizationManagerBeforeMethodInterceptor jsr250(AuthorizationManager<MethodInvocation> authorizationManager) {
    AuthorizationManagerBeforeMethodInterceptor interceptor = new AuthorizationManagerBeforeMethodInterceptor(
            AuthorizationMethodPointcuts.forAnnotations(RolesAllowed.class, DenyAll.class, PermitAll.class), authorizationManager);
    interceptor.setOrder(AuthorizationInterceptorsOrder.JSR250.getOrder());
    return interceptor;
  }

  /**
   * Determine if an {@link Authentication} has access to the {@link MethodInvocation}
   * using the configured {@link AuthorizationManager}.
   *
   * @param mi the {@link MethodInvocation} to check
   * @throws AccessDeniedException if access is not granted
   */
  @Override
  public @Nullable Object invoke(MethodInvocation mi) throws Throwable {
    return attemptAuthorization(mi);
  }

  @Override
  public int getOrder() {
    return this.order;
  }

  public void setOrder(int order) {
    this.order = order;
  }

  /**
   * Use this {@link AuthorizationEventPublisher} to publish the
   * {@link AuthorizationManager} result.
   */
  public void setAuthorizationEventPublisher(AuthorizationEventPublisher eventPublisher) {
    Assert.notNull(eventPublisher, "eventPublisher is required");
    this.eventPublisher = eventPublisher;
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public Pointcut getPointcut() {
    return this.pointcut;
  }

  @Override
  public Advice getAdvice() {
    return this;
  }

  @Override
  public boolean isPerInstance() {
    return true;
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   *
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    this.securityContextHolderStrategy = () -> securityContextHolderStrategy;
  }

  private @Nullable Object attemptAuthorization(MethodInvocation mi) throws Throwable {
    this.logger.debug("Authorizing method invocation {}", mi);
    AuthorizationResult result;
    try {
      result = this.authorizationManager.authorize(this::getAuthentication, mi);
    }
    catch (AuthorizationDeniedException denied) {
      return handle(mi, denied);
    }
    if (result != null) {
      this.eventPublisher.publishAuthorizationEvent(this::getAuthentication, mi, result);
    }
    if (result != null && !result.isGranted()) {
      this.logger.debug("Failed to authorize {} with authorization manager {} and result {}", mi, authorizationManager, result);
      return handle(mi, result);
    }
    this.logger.debug("Authorized method invocation {}", mi);
    return proceed(mi);
  }

  private @Nullable Object proceed(MethodInvocation mi) throws Throwable {
    try {
      return mi.proceed();
    }
    catch (AuthorizationDeniedException ex) {
      if (this.authorizationManager instanceof MethodAuthorizationDeniedHandler handler) {
        return handler.handleDeniedInvocation(mi, ex);
      }
      return this.defaultHandler.handleDeniedInvocation(mi, ex);
    }
  }

  private @Nullable Object handle(MethodInvocation mi, AuthorizationDeniedException denied) {
    if (this.authorizationManager instanceof MethodAuthorizationDeniedHandler handler) {
      return handler.handleDeniedInvocation(mi, denied);
    }
    return this.defaultHandler.handleDeniedInvocation(mi, denied);
  }

  private @Nullable Object handle(MethodInvocation mi, AuthorizationResult result) {
    if (this.authorizationManager instanceof MethodAuthorizationDeniedHandler handler) {
      return handler.handleDeniedInvocation(mi, result);
    }
    return this.defaultHandler.handleDeniedInvocation(mi, result);
  }

  private Authentication getAuthentication() {
    Authentication authentication = this.securityContextHolderStrategy.get().getContext().getAuthentication();
    if (authentication == null) {
      throw new AuthenticationCredentialsNotFoundException(
              "An Authentication object was not found in the SecurityContext");
    }
    return authentication;
  }

}
