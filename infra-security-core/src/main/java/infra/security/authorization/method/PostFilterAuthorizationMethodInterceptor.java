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
import infra.expression.EvaluationContext;
import infra.security.access.expression.method.MethodSecurityExpressionHandler;
import infra.security.access.prepost.PostFilter;
import infra.security.authentication.AuthenticationCredentialsNotFoundException;
import infra.security.core.Authentication;
import infra.security.core.annotation.AnnotationTemplateExpressionDefaults;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;

/**
 * A {@link MethodInterceptor} which filters a {@code returnedObject} from the
 * {@link MethodInvocation} by evaluating an expression from the {@link PostFilter}
 * annotation.
 *
 * @author Evgeniy Cheban
 * @author Josh Cummings
 */
public final class PostFilterAuthorizationMethodInterceptor implements AuthorizationAdvisor {

  private Supplier<SecurityContextHolderStrategy> securityContextHolderStrategy = SecurityContextHolder::getContextHolderStrategy;

  private PostFilterExpressionAttributeRegistry registry = new PostFilterExpressionAttributeRegistry();

  private int order = AuthorizationInterceptorsOrder.POST_FILTER.getOrder();

  private final Pointcut pointcut;

  /**
   * Creates a {@link PostFilterAuthorizationMethodInterceptor} using the provided
   * parameters
   */
  public PostFilterAuthorizationMethodInterceptor() {
    this.pointcut = AuthorizationMethodPointcuts.forAnnotations(PostFilter.class);
  }

  /**
   * Use this {@link MethodSecurityExpressionHandler}.
   *
   * @param expressionHandler the {@link MethodSecurityExpressionHandler} to use
   */
  public void setExpressionHandler(MethodSecurityExpressionHandler expressionHandler) {
    this.registry.setExpressionHandler(expressionHandler);
  }

  /**
   * Configure pre/post-authorization template resolution
   * <p>
   * By default, this value is <code>null</code>, which indicates that templates should
   * not be resolved.
   *
   * @param defaults - whether to resolve pre/post-authorization templates parameters
   */
  public void setTemplateDefaults(AnnotationTemplateExpressionDefaults defaults) {
    this.registry.setTemplateDefaults(defaults);
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public int getOrder() {
    return this.order;
  }

  public void setOrder(int order) {
    this.order = order;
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
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy strategy) {
    this.securityContextHolderStrategy = () -> strategy;
  }

  /**
   * Filter a {@code returnedObject} using the {@link PostFilter} annotation that the
   * {@link MethodInvocation} specifies.
   *
   * @param mi the {@link MethodInvocation} to check check
   * @return filtered {@code returnedObject}
   */
  @Override
  public @Nullable Object invoke(MethodInvocation mi) throws Throwable {
    Object returnedObject = mi.proceed();
    ExpressionAttribute attribute = this.registry.getAttribute(mi);
    if (attribute == null) {
      return returnedObject;
    }
    MethodSecurityExpressionHandler expressionHandler = this.registry.getExpressionHandler();
    EvaluationContext ctx = expressionHandler.createEvaluationContext(this::getAuthentication, mi);
    return expressionHandler.filter(returnedObject, attribute.getExpression(), ctx);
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
