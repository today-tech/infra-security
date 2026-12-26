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
import org.jspecify.annotations.Nullable;

import java.lang.reflect.Method;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import infra.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import infra.security.access.expression.method.MethodSecurityExpressionHandler;
import infra.security.core.annotation.AnnotationTemplateExpressionDefaults;
import infra.util.Assert;
import infra.util.MethodClassKey;

/**
 * For internal use only, as this contract is likely to change
 *
 * @author Evgeniy Cheban
 * @author DingHao
 */
abstract class AbstractExpressionAttributeRegistry<T extends ExpressionAttribute> {

  private final Map<MethodClassKey, T> cachedAttributes = new ConcurrentHashMap<>();

  private MethodSecurityExpressionHandler expressionHandler = new DefaultMethodSecurityExpressionHandler();

  /**
   * Returns an {@link ExpressionAttribute} for the {@link MethodInvocation}.
   *
   * @param mi the {@link MethodInvocation} to use
   * @return the {@link ExpressionAttribute} to use
   */
  final T getAttribute(MethodInvocation mi) {
    Method method = mi.getMethod();
    Object target = mi.getThis();
    Class<?> targetClass = (target != null) ? target.getClass() : null;
    return getAttribute(method, targetClass);
  }

  /**
   * Returns an {@link ExpressionAttribute} for the method and the target class.
   *
   * @param method the method
   * @param targetClass the target class
   * @return the {@link ExpressionAttribute} to use
   */
  final T getAttribute(Method method, @Nullable Class<?> targetClass) {
    MethodClassKey cacheKey = new MethodClassKey(method, targetClass);
    return cachedAttributes.computeIfAbsent(cacheKey, (k) -> resolveAttribute(method, targetClass));
  }

  /**
   * Returns the {@link MethodSecurityExpressionHandler}.
   *
   * @return the {@link MethodSecurityExpressionHandler} to use
   */
  MethodSecurityExpressionHandler getExpressionHandler() {
    return this.expressionHandler;
  }

  void setExpressionHandler(MethodSecurityExpressionHandler expressionHandler) {
    Assert.notNull(expressionHandler, "expressionHandler is required");
    this.expressionHandler = expressionHandler;
  }

  abstract void setTemplateDefaults(AnnotationTemplateExpressionDefaults adapter);

  /**
   * Subclasses should implement this method to provide the non-null
   * {@link ExpressionAttribute} for the method and the target class.
   *
   * @param method the method
   * @param targetClass the target class
   * @return {@link ExpressionAttribute} or null if not found.
   */
  abstract @Nullable T resolveAttribute(Method method, @Nullable Class<?> targetClass);

  Class<?> targetClass(Method method, @Nullable Class<?> targetClass) {
    return (targetClass != null) ? targetClass : method.getDeclaringClass();
  }

}
