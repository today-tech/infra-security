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

package infra.security.web.util.matcher;

import infra.expression.EvaluationContext;
import infra.expression.Expression;
import infra.expression.spel.standard.SpelExpressionParser;
import infra.expression.spel.support.StandardEvaluationContext;
import infra.security.web.authentication.DelegatingAuthenticationEntryPoint;
import infra.web.ServerHttpExchange;

/**
 * A RequestMatcher implementation which uses a SpEL expression
 *
 * <p>
 * With the default EvaluationContext ({@link ELRequestMatcherContext}) you can use
 * <code>hasIpAddress()</code> and <code>hasHeader()</code>
 * </p>
 *
 * <p>
 * See {@link DelegatingAuthenticationEntryPoint} for an example configuration.
 * </p>
 *
 * @author Mike Wiesner
 */
public class ELRequestMatcher implements RequestMatcher {

  private final Expression expression;

  public ELRequestMatcher(String el) {
    SpelExpressionParser parser = new SpelExpressionParser();
    this.expression = parser.parseExpression(el);
  }

  @Override
  public boolean matches(ServerHttpExchange request) {
    EvaluationContext context = createELContext(request);
    Boolean result = this.expression.getValue(context, Boolean.class);
    if (result == null) {
      throw new IllegalStateException("The expression " + this.expression.getExpressionString() + " returned null. Expected true|false");
    }
    return result;
  }

  /**
   * Subclasses can override this methode if they want to use a different EL root
   * context
   *
   * @return EL root context which is used to evaluate the expression
   */
  public EvaluationContext createELContext(ServerHttpExchange request) {
    return new StandardEvaluationContext(new ELRequestMatcherContext(request));
  }

  @Override
  public String toString() {
    return "EL [el=\"%s\"]".formatted(this.expression.getExpressionString());
  }

}
