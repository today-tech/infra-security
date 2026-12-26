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

import java.util.function.Supplier;

import infra.expression.EvaluationContext;
import infra.expression.Expression;
import infra.util.Assert;
import infra.security.access.expression.ExpressionUtils;
import infra.security.access.expression.SecurityExpressionHandler;
import infra.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.AuthorizationResult;
import infra.security.authorization.ExpressionAuthorizationDecision;
import infra.security.core.Authentication;

/**
 * An expression-based {@link AuthorizationManager} that determines the access by
 * evaluating the provided expression against the {@link MethodInvocation}.
 *
 * @author Josh Cummings
 */
public final class MethodExpressionAuthorizationManager implements AuthorizationManager<MethodInvocation> {

  private SecurityExpressionHandler<MethodInvocation> expressionHandler = new DefaultMethodSecurityExpressionHandler();

  private Expression expression;

  /**
   * Creates an instance.
   *
   * @param expressionString the raw expression string to parse
   */
  public MethodExpressionAuthorizationManager(String expressionString) {
    Assert.hasText(expressionString, "expressionString cannot be empty");
    this.expression = this.expressionHandler.getExpressionParser().parseExpression(expressionString);
  }

  /**
   * Sets the {@link SecurityExpressionHandler} to be used. The default is
   * {@link DefaultMethodSecurityExpressionHandler}.
   *
   * @param expressionHandler the {@link SecurityExpressionHandler} to use
   */
  public void setExpressionHandler(SecurityExpressionHandler<MethodInvocation> expressionHandler) {
    Assert.notNull(expressionHandler, "expressionHandler is required");
    this.expressionHandler = expressionHandler;
    this.expression = expressionHandler.getExpressionParser()
            .parseExpression(this.expression.getExpressionString());
  }

  /**
   * Determines the access by evaluating the provided expression.
   *
   * @param authentication the {@link Supplier} of the {@link Authentication} to check
   * @param context the {@link MethodInvocation} to check
   * @return an {@link ExpressionAuthorizationDecision} based on the evaluated
   * expression
   */
  @Override
  @SuppressWarnings("NullAway") // FIXME: Dataflow analysis limitation
  public AuthorizationResult authorize(Supplier<? extends @Nullable Authentication> authentication,
          MethodInvocation context) {
    EvaluationContext ctx = this.expressionHandler.createEvaluationContext(authentication, context);
    boolean granted = ExpressionUtils.evaluateAsBoolean(this.expression, ctx);
    return new ExpressionAuthorizationDecision(granted, this.expression);
  }

  @Override
  public String toString() {
    return "WebExpressionAuthorizationManager[expression='" + this.expression + "']";
  }

}
