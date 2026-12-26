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

import org.jspecify.annotations.Nullable;

import infra.expression.EvaluationContext;
import infra.expression.EvaluationException;
import infra.expression.Expression;
import infra.util.Assert;

import infra.security.authorization.AuthorizationResult;
import infra.security.authorization.ExpressionAuthorizationDecision;
import infra.security.authorization.ReactiveAuthorizationManager;
import infra.security.core.Authentication;
import reactor.core.publisher.Mono;

/**
 * For internal use only, as this contract is likely to change.
 *
 * @author Evgeniy Cheban
 */
final class ReactiveExpressionUtils {

  static Mono<AuthorizationResult> evaluate(Expression expr, EvaluationContext ctx) {
    return evaluate(expr, ctx, Mono.empty(), null);
  }

  static <T> Mono<AuthorizationResult> evaluate(Expression expr, EvaluationContext ctx,
          Mono<Authentication> authentication, @Nullable T context) {
    return Mono.defer(() -> {
      Object value;
      try {
        value = expr.getValue(ctx);
      }
      catch (EvaluationException ex) {
        return Mono.error(() -> new IllegalArgumentException(
                "Failed to evaluate expression '" + expr.getExpressionString() + "'", ex));
      }
      if (value instanceof ReactiveAuthorizationManager<?> manager) {
        Assert.notNull(context, "context is required");
        return ((ReactiveAuthorizationManager<T>) manager).authorize(authentication, context);
      }
      if (value instanceof Mono<?> mono) {
        return mono.flatMap((data) -> adapt(expr, data));
      }
      return adapt(expr, value);
    });
  }

  private static Mono<AuthorizationResult> adapt(Expression expr, @Nullable Object value) {
    if (value instanceof Boolean granted) {
      return Mono.just(new ExpressionAuthorizationDecision(granted, expr));
    }
    if (value instanceof AuthorizationResult decision) {
      return Mono.just(decision);
    }
    return createInvalidReturnTypeMono(expr);
  }

  static Mono<Boolean> evaluateAsBoolean(Expression expr, EvaluationContext ctx) {
    return Mono.defer(() -> {
      Object value;
      try {
        value = expr.getValue(ctx);
      }
      catch (EvaluationException ex) {
        return Mono.error(() -> new IllegalArgumentException(
                "Failed to evaluate expression '" + expr.getExpressionString() + "'", ex));
      }
      if (value instanceof Boolean) {
        return Mono.just((Boolean) value);
      }
      if (value instanceof Mono<?>) {
        Mono<?> monoValue = (Mono<?>) value;
        // @formatter:off
				return monoValue
						.filter(Boolean.class::isInstance)
						.map(Boolean.class::cast)
						.switchIfEmpty(createInvalidReturnTypeMono(expr));
				// @formatter:on
      }
      return createInvalidReturnTypeMono(expr);
    });
  }

  private static <T> Mono<T> createInvalidReturnTypeMono(Expression expr) {
    return Mono.error(() -> new IllegalStateException("Expression: '" + expr.getExpressionString()
            + "' must return boolean, Mono<Boolean>, AuthorizationResult, or Mono<AuthorizationResult>"));
  }

  private ReactiveExpressionUtils() {
  }

}
