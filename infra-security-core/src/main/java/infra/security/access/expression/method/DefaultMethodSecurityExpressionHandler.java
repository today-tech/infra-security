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

package infra.security.access.expression.method;

import org.aopalliance.intercept.MethodInvocation;
import org.jspecify.annotations.Nullable;

import java.lang.reflect.Array;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.stream.Stream;

import infra.core.ParameterNameDiscoverer;
import infra.expression.BeanResolver;
import infra.expression.EvaluationContext;
import infra.expression.Expression;
import infra.expression.TypedValue;
import infra.expression.spel.support.StandardEvaluationContext;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.access.PermissionCacheOptimizer;
import infra.security.access.expression.AbstractSecurityExpressionHandler;
import infra.security.access.expression.ExpressionUtils;
import infra.security.access.expression.SecurityExpressionRoot;
import infra.security.authorization.AuthorizationManagerFactory;
import infra.security.core.Authentication;
import infra.security.core.parameters.DefaultSecurityParameterNameDiscoverer;
import infra.util.Assert;

/**
 * The standard implementation of {@code MethodSecurityExpressionHandler}.
 * <p>
 * A single instance should usually be shared amongst the beans that require expression
 * support.
 *
 * @author Luke Taylor
 * @author Evgeniy Cheban
 * @author Blagoja Stamatovski
 * @author Steve Riesenberg
 */
public class DefaultMethodSecurityExpressionHandler extends AbstractSecurityExpressionHandler<MethodInvocation>
        implements MethodSecurityExpressionHandler {

  private static final String DEFAULT_ROLE_PREFIX = "ROLE_";

  protected final Logger logger = LoggerFactory.getLogger(getClass());

  private ParameterNameDiscoverer parameterNameDiscoverer = new DefaultSecurityParameterNameDiscoverer();

  private @Nullable PermissionCacheOptimizer permissionCacheOptimizer = null;

  private String defaultRolePrefix = DEFAULT_ROLE_PREFIX;

  public DefaultMethodSecurityExpressionHandler() {
  }

  /**
   * Uses a {@link MethodSecurityEvaluationContext} as the <tt>EvaluationContext</tt>
   * implementation.
   */
  @Override
  public StandardEvaluationContext createEvaluationContextInternal(@Nullable Authentication auth, MethodInvocation mi) {
    return new MethodSecurityEvaluationContext(auth, mi, getParameterNameDiscoverer());
  }

  @Override
  public EvaluationContext createEvaluationContext(Supplier<? extends @Nullable Authentication> authentication, MethodInvocation mi) {
    MethodSecurityExpressionOperations root = createSecurityExpressionRoot(authentication, mi);
    MethodSecurityEvaluationContext ctx = new MethodSecurityEvaluationContext(root, mi, getParameterNameDiscoverer());
    BeanResolver beanResolver = getBeanResolver();
    if (beanResolver != null) {
      ctx.setBeanResolver(beanResolver);
    }
    return ctx;
  }

  /**
   * Creates the root object for expression evaluation.
   */
  @Override
  protected MethodSecurityExpressionOperations createSecurityExpressionRoot(@Nullable Authentication authentication, MethodInvocation invocation) {
    return createSecurityExpressionRoot(() -> authentication, invocation);
  }

  private MethodSecurityExpressionOperations createSecurityExpressionRoot(Supplier<? extends @Nullable Authentication> authentication, MethodInvocation invocation) {
    MethodSecurityExpressionRoot root = new MethodSecurityExpressionRoot(authentication, invocation);
    root.setThis(invocation.getThis());
    root.setAuthorizationManagerFactory(getAuthorizationManagerFactory());
    root.setPermissionEvaluator(getPermissionEvaluator());
    if (!DEFAULT_ROLE_PREFIX.equals(this.defaultRolePrefix)) {
      // Ensure SecurityExpressionRoot can strip the custom role prefix
      root.setDefaultRolePrefix(getDefaultRolePrefix());
    }
    return root;
  }

  /**
   * Filters the {@code filterTarget} object (which must be either a {@link Collection},
   * {@code Array}, {@link Map} or {@link Stream}), by evaluating the supplied
   * expression.
   * <p>
   * Returns new instances of the same type as the supplied {@code filterTarget} object
   *
   * @return The filtered {@link Collection}, {@code Array}, {@link Map} or
   * {@link Stream}
   */
  @Override
  public Object filter(@Nullable Object filterTarget, Expression filterExpression, EvaluationContext ctx) {
    MethodSecurityExpressionOperations rootObject = (MethodSecurityExpressionOperations) ctx.getRootObject().getValue();
    Assert.notNull(rootObject, "rootObject is required");
    this.logger.debug("Filtering with expression: {}", filterExpression.getExpressionString());
    if (filterTarget instanceof Collection) {
      return filterCollection((Collection<?>) filterTarget, filterExpression, ctx, rootObject);
    }
    if (filterTarget != null && filterTarget.getClass().isArray()) {
      return filterArray((Object[]) filterTarget, filterExpression, ctx, rootObject);
    }
    if (filterTarget instanceof Map) {
      return filterMap((Map<?, ?>) filterTarget, filterExpression, ctx, rootObject);
    }
    if (filterTarget instanceof Stream) {
      return filterStream((Stream<?>) filterTarget, filterExpression, ctx, rootObject);
    }
    throw new IllegalArgumentException(
            "Filter target must be a collection, array, map or stream type, but was " + filterTarget);
  }

  private <T> Object filterCollection(Collection<T> filterTarget, Expression filterExpression, EvaluationContext ctx,
          MethodSecurityExpressionOperations rootObject) {
    this.logger.debug("Filtering collection with {} elements", filterTarget.size());
    List<T> retain = new ArrayList<>(filterTarget.size());
    if (this.permissionCacheOptimizer != null) {
      this.permissionCacheOptimizer.cachePermissionsFor(rootObject.getAuthentication(), filterTarget);
    }
    for (T filterObject : filterTarget) {
      rootObject.setFilterObject(filterObject);
      if (ExpressionUtils.evaluateAsBoolean(filterExpression, ctx)) {
        retain.add(filterObject);
      }
    }
    this.logger.debug("Retaining elements: {}", retain);
    try {
      filterTarget.clear();
      filterTarget.addAll(retain);
      return filterTarget;
    }
    catch (UnsupportedOperationException readonly) {
      this.logger.trace("Collection threw exception: {}. Will return a new instance instead of mutating its state.", readonly.getMessage());
      return retain;
    }
  }

  private Object filterArray(Object[] filterTarget, Expression filterExpression, EvaluationContext ctx,
          MethodSecurityExpressionOperations rootObject) {
    List<Object> retain = new ArrayList<>(filterTarget.length);
    this.logger.debug("Filtering array with {} elements", filterTarget.length);
    if (this.permissionCacheOptimizer != null) {
      this.permissionCacheOptimizer.cachePermissionsFor(rootObject.getAuthentication(),
              Arrays.asList(filterTarget));
    }
    for (Object filterObject : filterTarget) {
      rootObject.setFilterObject(filterObject);
      if (ExpressionUtils.evaluateAsBoolean(filterExpression, ctx)) {
        retain.add(filterObject);
      }
    }
    this.logger.debug("Retaining elements: {}", retain);
    Object[] filtered = (Object[]) Array.newInstance(filterTarget.getClass().getComponentType(), retain.size());
    for (int i = 0; i < retain.size(); i++) {
      filtered[i] = retain.get(i);
    }
    return filtered;
  }

  private <K, V> Object filterMap(Map<K, V> filterTarget, Expression filterExpression, EvaluationContext ctx,
          MethodSecurityExpressionOperations rootObject) {
    Map<K, V> retain = new LinkedHashMap<>(filterTarget.size());
    this.logger.debug("Filtering map with {} elements", filterTarget.size());
    for (Map.Entry<K, V> filterObject : filterTarget.entrySet()) {
      rootObject.setFilterObject(filterObject);
      if (ExpressionUtils.evaluateAsBoolean(filterExpression, ctx)) {
        retain.put(filterObject.getKey(), filterObject.getValue());
      }
    }
    this.logger.debug("Retaining elements: {}", retain);
    try {
      filterTarget.clear();
      filterTarget.putAll(retain);
      return filterTarget;
    }
    catch (UnsupportedOperationException readonly) {
      this.logger.trace("Map threw exception: {}. Will return a new instance instead of mutating its state.",
              readonly.getMessage());
      return retain;
    }
  }

  private Object filterStream(final Stream<?> filterTarget, Expression filterExpression, EvaluationContext ctx,
          MethodSecurityExpressionOperations rootObject) {
    return filterTarget.filter((filterObject) -> {
      rootObject.setFilterObject(filterObject);
      return ExpressionUtils.evaluateAsBoolean(filterExpression, ctx);
    }).onClose(filterTarget::close);
  }

  /**
   * Sets the {@link ParameterNameDiscoverer} to use. The default is
   * {@link DefaultSecurityParameterNameDiscoverer}.
   */
  public void setParameterNameDiscoverer(ParameterNameDiscoverer parameterNameDiscoverer) {
    this.parameterNameDiscoverer = parameterNameDiscoverer;
  }

  /**
   * @return The current {@link ParameterNameDiscoverer}
   */
  protected ParameterNameDiscoverer getParameterNameDiscoverer() {
    return this.parameterNameDiscoverer;
  }

  public void setPermissionCacheOptimizer(PermissionCacheOptimizer permissionCacheOptimizer) {
    this.permissionCacheOptimizer = permissionCacheOptimizer;
  }

  @Override
  public void setReturnObject(@Nullable Object returnObject, EvaluationContext ctx) {
    TypedValue rootObject = ctx.getRootObject();
    Assert.notNull(rootObject, "rootObject is required");
    MethodSecurityExpressionOperations methodOperations = (MethodSecurityExpressionOperations) rootObject
            .getValue();
    Assert.state(methodOperations != null, "MethodSecurityExpressionOperations is required");
    methodOperations.setReturnObject(returnObject);
  }

  /**
   * <p>
   * Sets the default prefix to be added to
   * {@link SecurityExpressionRoot#hasAnyRole(String...)}
   * or
   * {@link SecurityExpressionRoot#hasRole(String)}.
   * For example, if hasRole("ADMIN") or hasRole("ROLE_ADMIN") is passed in, then the
   * role ROLE_ADMIN will be used when the defaultRolePrefix is "ROLE_" (default).
   * </p>
   *
   * <p>
   * If null or empty, then no default role prefix is used.
   * </p>
   *
   * @param defaultRolePrefix the default prefix to add to roles. Default "ROLE_".
   * @deprecated Use
   * {@link #setAuthorizationManagerFactory(AuthorizationManagerFactory)} instead
   */
  @Deprecated(since = "7.0")
  public void setDefaultRolePrefix(@Nullable String defaultRolePrefix) {
    if (defaultRolePrefix == null) {
      defaultRolePrefix = "";
    }
    getDefaultAuthorizationManagerFactory().setRolePrefix(defaultRolePrefix);
    this.defaultRolePrefix = defaultRolePrefix;
  }

  /**
   * @return The default role prefix
   * @deprecated Use
   * {@link #setAuthorizationManagerFactory(AuthorizationManagerFactory)} instead
   */
  @Deprecated(since = "7.0")
  protected String getDefaultRolePrefix() {
    return this.defaultRolePrefix;
  }

}
