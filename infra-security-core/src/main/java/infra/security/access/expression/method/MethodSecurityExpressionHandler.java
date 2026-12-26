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

import infra.expression.EvaluationContext;
import infra.expression.Expression;

import infra.security.access.expression.SecurityExpressionHandler;
import infra.security.core.Authentication;

/**
 * Extended expression-handler facade which adds methods which are specific to securing
 * method invocations.
 *
 * @author Luke Taylor
 */
public interface MethodSecurityExpressionHandler extends SecurityExpressionHandler<MethodInvocation> {

  /**
   * Filters a target collection or array. Only applies to method invocations.
   *
   * @param filterTarget the array or collection to be filtered.
   * @param filterExpression the expression which should be used as the filter
   * condition. If it returns false on evaluation, the object will be removed from the
   * returned collection
   * @param ctx the current evaluation context (as created through a call to
   * {@link #createEvaluationContext(Authentication, Object)}
   * @return the filtered collection or array
   */
  Object filter(@Nullable Object filterTarget, Expression filterExpression, EvaluationContext ctx);

  /**
   * Used to inform the expression system of the return object for the given evaluation
   * context. Only applies to method invocations.
   *
   * @param returnObject the return object value
   * @param ctx the context within which the object should be set (as created through a
   * call to
   * {@link #createEvaluationContext(Authentication, Object)}
   */
  void setReturnObject(@Nullable Object returnObject, EvaluationContext ctx);

}
