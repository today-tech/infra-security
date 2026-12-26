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

package infra.security.access.expression;

import org.jspecify.annotations.Nullable;

import infra.context.ApplicationContext;
import infra.context.ApplicationContextAware;
import infra.context.expression.BeanFactoryResolver;
import infra.expression.BeanResolver;
import infra.expression.EvaluationContext;
import infra.expression.ExpressionParser;
import infra.expression.spel.standard.SpelExpressionParser;
import infra.expression.spel.support.StandardEvaluationContext;
import infra.util.Assert;

import infra.security.access.PermissionEvaluator;
import infra.security.access.hierarchicalroles.RoleHierarchy;
import infra.security.authorization.AuthorizationManagerFactory;
import infra.security.authorization.DefaultAuthorizationManagerFactory;
import infra.security.core.Authentication;

/**
 * Base implementation of the facade which isolates INFRA Security's requirements for
 * evaluating security expressions from the implementation of the underlying expression
 * objects.
 *
 * @author Luke Taylor
 * @author Evgeniy Cheban
 * @author Steve Riesenberg
 */
public abstract class AbstractSecurityExpressionHandler<T>
        implements SecurityExpressionHandler<T>, ApplicationContextAware {

  private ExpressionParser expressionParser = new SpelExpressionParser();

  private @Nullable BeanResolver beanResolver;

  private @Nullable RoleHierarchy roleHierarchy;

  private AuthorizationManagerFactory<T> authorizationManagerFactory = new DefaultAuthorizationManagerFactory<>();

  private PermissionEvaluator permissionEvaluator = new DenyAllPermissionEvaluator();

  @Override
  public final ExpressionParser getExpressionParser() {
    return this.expressionParser;
  }

  public final void setExpressionParser(ExpressionParser expressionParser) {
    Assert.notNull(expressionParser, "expressionParser is required");
    this.expressionParser = expressionParser;
  }

  /**
   * Invokes the internal template methods to create {@code StandardEvaluationContext}
   * and {@code SecurityExpressionRoot} objects.
   *
   * @param authentication the current authentication object
   * @param invocation the invocation (filter, method, channel)
   * @return the context object for use in evaluating the expression, populated with a
   * suitable root object.
   */
  @Override
  public final EvaluationContext createEvaluationContext(@Nullable Authentication authentication, T invocation) {
    SecurityExpressionOperations root = createSecurityExpressionRoot(authentication, invocation);
    StandardEvaluationContext ctx = createEvaluationContextInternal(authentication, invocation);
    if (this.beanResolver != null) {
      ctx.setBeanResolver(this.beanResolver);
    }
    ctx.setRootObject(root);
    return ctx;
  }

  /**
   * Override to create a custom instance of {@code StandardEvaluationContext}.
   * <p>
   * The returned object will have a {@code SecurityExpressionRootPropertyAccessor}
   * added, allowing beans in the {@code ApplicationContext} to be accessed via
   * expression properties.
   *
   * @param authentication the current authentication object
   * @param invocation the invocation (filter, method, channel)
   * @return A {@code StandardEvaluationContext} or potentially a custom subclass if
   * overridden.
   */
  protected StandardEvaluationContext createEvaluationContextInternal(@Nullable Authentication authentication,
          T invocation) {
    return new StandardEvaluationContext();
  }

  /**
   * Implement in order to create a root object of the correct type for the supported
   * invocation type.
   *
   * @param authentication the current authentication object
   * @param invocation the invocation (filter, method, channel)
   * @return the object
   */
  protected abstract SecurityExpressionOperations createSecurityExpressionRoot(
          @Nullable Authentication authentication, T invocation);

  /**
   * Sets the {@link AuthorizationManagerFactory} to be used. The default is
   * {@link DefaultAuthorizationManagerFactory}.
   *
   * @param authorizationManagerFactory the {@link AuthorizationManagerFactory} to use.
   * Cannot be null.
   */
  public final void setAuthorizationManagerFactory(AuthorizationManagerFactory<T> authorizationManagerFactory) {
    Assert.notNull(authorizationManagerFactory, "authorizationManagerFactory is required");
    this.authorizationManagerFactory = authorizationManagerFactory;
  }

  protected final AuthorizationManagerFactory<T> getAuthorizationManagerFactory() {
    return this.authorizationManagerFactory;
  }

  /**
   * Allows accessing the {@link DefaultAuthorizationManagerFactory} for getting and
   * setting defaults. This method will be removed in INFRA Security 8.
   *
   * @return the {@link DefaultAuthorizationManagerFactory}
   * @throws IllegalStateException if a different {@link AuthorizationManagerFactory}
   * was already set
   * @deprecated Use
   * {@link #setAuthorizationManagerFactory(AuthorizationManagerFactory)} instead
   */
  @Deprecated(since = "7.0")
  protected final DefaultAuthorizationManagerFactory<T> getDefaultAuthorizationManagerFactory() {
    if (!(this.authorizationManagerFactory instanceof DefaultAuthorizationManagerFactory<T> defaultAuthorizationManagerFactory)) {
      throw new IllegalStateException(
              "authorizationManagerFactory must be an instance of DefaultAuthorizationManagerFactory");
    }

    return defaultAuthorizationManagerFactory;
  }

  /**
   * @deprecated Use
   * {@link #setAuthorizationManagerFactory(AuthorizationManagerFactory)} instead
   */
  @Deprecated(since = "7.0")
  public void setRoleHierarchy(@Nullable RoleHierarchy roleHierarchy) {
    if (roleHierarchy != null) {
      getDefaultAuthorizationManagerFactory().setRoleHierarchy(roleHierarchy);
    }
    this.roleHierarchy = roleHierarchy;
  }

  protected PermissionEvaluator getPermissionEvaluator() {
    return this.permissionEvaluator;
  }

  public void setPermissionEvaluator(PermissionEvaluator permissionEvaluator) {
    this.permissionEvaluator = permissionEvaluator;
  }

  protected @Nullable BeanResolver getBeanResolver() {
    return this.beanResolver;
  }

  @Override
  public void setApplicationContext(ApplicationContext applicationContext) {
    this.beanResolver = new BeanFactoryResolver(applicationContext);
  }

}
