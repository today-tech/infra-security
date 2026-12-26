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

package infra.security.messaging.access.expression;

import org.jspecify.annotations.Nullable;
import infra.expression.BeanResolver;
import infra.expression.EvaluationContext;
import infra.expression.spel.support.StandardEvaluationContext;
import infra.messaging.Message;

import java.util.function.Supplier;

import infra.security.access.expression.AbstractSecurityExpressionHandler;
import infra.security.access.expression.SecurityExpressionHandler;
import infra.security.access.expression.SecurityExpressionOperations;
import infra.security.authentication.AuthenticationTrustResolver;
import infra.security.authorization.AuthorizationManagerFactory;
import infra.security.core.Authentication;

/**
 * The default implementation of {@link SecurityExpressionHandler} which uses a
 * {@link MessageSecurityExpressionRoot}.
 *
 * @param <T> the type for the body of the Message
 * @author Rob Winch
 * @author Evgeniy Cheban
 */
public class DefaultMessageSecurityExpressionHandler<T> extends AbstractSecurityExpressionHandler<Message<T>> {

  @Override
  public EvaluationContext createEvaluationContext(Supplier<? extends @Nullable Authentication> authentication,
          Message<T> message) {
    MessageSecurityExpressionRoot<T> root = createSecurityExpressionRoot(authentication, message);
    StandardEvaluationContext ctx = new StandardEvaluationContext(root);
    BeanResolver beanResolver = getBeanResolver();
    if (beanResolver != null) {
      ctx.setBeanResolver(beanResolver);
    }
    return ctx;
  }

  @Override
  protected SecurityExpressionOperations createSecurityExpressionRoot(@Nullable Authentication authentication,
          Message<T> invocation) {
    return createSecurityExpressionRoot(() -> authentication, invocation);
  }

  private MessageSecurityExpressionRoot<T> createSecurityExpressionRoot(
          Supplier<? extends Authentication> authentication, Message<T> invocation) {
    MessageSecurityExpressionRoot<T> root = new MessageSecurityExpressionRoot<>(authentication, invocation);
    root.setAuthorizationManagerFactory(getAuthorizationManagerFactory());
    root.setPermissionEvaluator(getPermissionEvaluator());
    return root;
  }

  /**
   * @deprecated Use
   * {@link #setAuthorizationManagerFactory(AuthorizationManagerFactory)} instead
   */
  @Deprecated(since = "7.0")
  public void setTrustResolver(AuthenticationTrustResolver trustResolver) {
    getDefaultAuthorizationManagerFactory().setTrustResolver(trustResolver);
  }

}
