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

package infra.security.web.access.expression;

import org.jspecify.annotations.Nullable;

import java.util.function.Supplier;

import infra.expression.EvaluationContext;
import infra.expression.spel.support.StandardEvaluationContext;
import infra.util.Assert;
import infra.security.access.expression.AbstractSecurityExpressionHandler;
import infra.security.access.expression.SecurityExpressionHandler;
import infra.security.access.expression.SecurityExpressionOperations;
import infra.security.access.expression.SecurityExpressionRoot;
import infra.security.authentication.AuthenticationTrustResolver;
import infra.security.authentication.AuthenticationTrustResolverImpl;
import infra.security.authorization.AuthorizationManagerFactory;
import infra.security.core.Authentication;
import infra.security.web.access.intercept.RequestAuthorizationContext;

/**
 * A {@link SecurityExpressionHandler} that uses a {@link RequestAuthorizationContext} to
 * create a {@link WebSecurityExpressionRoot}.
 *
 * @author Evgeniy Cheban
 * @author Steve Riesenberg
 */
public class DefaultHttpSecurityExpressionHandler extends AbstractSecurityExpressionHandler<RequestAuthorizationContext>
        implements SecurityExpressionHandler<RequestAuthorizationContext> {

  private static final String DEFAULT_ROLE_PREFIX = "ROLE_";

  private String defaultRolePrefix = DEFAULT_ROLE_PREFIX;

  @Override
  @SuppressWarnings("NullAway")
  public EvaluationContext createEvaluationContext(Supplier<? extends @Nullable Authentication> authentication,
          RequestAuthorizationContext context) {
    WebSecurityExpressionRoot root = createSecurityExpressionRoot(authentication, context);
    StandardEvaluationContext ctx = new StandardEvaluationContext(root);
    ctx.setBeanResolver(getBeanResolver());
    context.getVariables().forEach(ctx::setVariable);
    return ctx;
  }

  @Override
  protected SecurityExpressionOperations createSecurityExpressionRoot(@Nullable Authentication authentication,
          RequestAuthorizationContext context) {
    return createSecurityExpressionRoot(() -> authentication, context);
  }

  private WebSecurityExpressionRoot createSecurityExpressionRoot(
          Supplier<? extends @Nullable Authentication> authentication, RequestAuthorizationContext context) {
    WebSecurityExpressionRoot root = new WebSecurityExpressionRoot(authentication, context);
    root.setAuthorizationManagerFactory(getAuthorizationManagerFactory());
    root.setPermissionEvaluator(getPermissionEvaluator());
    if (!DEFAULT_ROLE_PREFIX.equals(this.defaultRolePrefix)) {
      // Ensure SecurityExpressionRoot can strip the custom role prefix
      root.setDefaultRolePrefix(this.defaultRolePrefix);
    }
    return root;
  }

  /**
   * Sets the {@link AuthenticationTrustResolver} to be used. The default is
   * {@link AuthenticationTrustResolverImpl}.
   *
   * @param trustResolver the {@link AuthenticationTrustResolver} to use
   * @deprecated Use
   * {@link #setAuthorizationManagerFactory(AuthorizationManagerFactory)} instead
   */
  @Deprecated(since = "7.0")
  public void setTrustResolver(AuthenticationTrustResolver trustResolver) {
    getDefaultAuthorizationManagerFactory().setTrustResolver(trustResolver);
  }

  /**
   * Sets the default prefix to be added to
   * {@link SecurityExpressionRoot#hasAnyRole(String...)}
   * or
   * {@link SecurityExpressionRoot#hasRole(String)}.
   * For example, if hasRole("ADMIN") or hasRole("ROLE_ADMIN") is passed in, then the
   * role ROLE_ADMIN will be used when the defaultRolePrefix is "ROLE_" (default).
   *
   * @param defaultRolePrefix the default prefix to add to roles. The default is
   * "ROLE_".
   * @deprecated Use
   * {@link #setAuthorizationManagerFactory(AuthorizationManagerFactory)} instead
   */
  @Deprecated(since = "7.0")
  public void setDefaultRolePrefix(String defaultRolePrefix) {
    Assert.notNull(defaultRolePrefix, "defaultRolePrefix is required");
    getDefaultAuthorizationManagerFactory().setRolePrefix(defaultRolePrefix);
    this.defaultRolePrefix = defaultRolePrefix;
  }

}
