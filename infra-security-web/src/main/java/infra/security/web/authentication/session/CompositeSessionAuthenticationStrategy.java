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

package infra.security.web.authentication.session;

import java.util.List;

import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.core.Authentication;
import infra.session.Session;
import infra.web.ServerHttpExchange;

/**
 * A {@link SessionAuthenticationStrategy} that accepts multiple
 * {@link SessionAuthenticationStrategy} implementations to delegate to. Each
 * {@link SessionAuthenticationStrategy} is invoked in turn. The invocations are short
 * circuited if any exception, (i.e. SessionAuthenticationException) is thrown.
 *
 * <p>
 * Typical usage would include having the following delegates (in this order)
 * </p>
 *
 * <ul>
 * <li>{@link ConcurrentSessionControlAuthenticationStrategy} - verifies that a user is
 * allowed to authenticate (i.e. they have not already logged into the application.</li>
 * <li>{@link SessionFixationProtectionStrategy} - If session fixation is desired,
 * {@link SessionFixationProtectionStrategy} should be after
 * {@link ConcurrentSessionControlAuthenticationStrategy} to prevent unnecessary
 * {@link Session} creation if the
 * {@link ConcurrentSessionControlAuthenticationStrategy} rejects authentication.</li>
 * <li>{@link RegisterSessionAuthenticationStrategy} - It is important this is after
 * {@link SessionFixationProtectionStrategy} so that the correct session is registered.
 * </li>
 * </ul>
 *
 * @author Rob Winch
 */
public class CompositeSessionAuthenticationStrategy implements SessionAuthenticationStrategy {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private final List<SessionAuthenticationStrategy> delegateStrategies;

  public CompositeSessionAuthenticationStrategy(List<SessionAuthenticationStrategy> delegateStrategies) {
    Assert.notEmpty(delegateStrategies, "delegateStrategies cannot be null or empty");
    for (SessionAuthenticationStrategy strategy : delegateStrategies) {
      Assert.notNull(strategy, () -> "delegateStrategies cannot contain null entires. Got " + delegateStrategies);
    }
    this.delegateStrategies = delegateStrategies;
  }

  @Override
  public void onAuthentication(Authentication authentication, ServerHttpExchange request) throws SessionAuthenticationException {
    int currentPosition = 0;
    int size = this.delegateStrategies.size();
    for (SessionAuthenticationStrategy delegate : this.delegateStrategies) {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Preparing session with {} ({}/{})", delegate.getClass().getSimpleName(), ++currentPosition, size);
      }
      delegate.onAuthentication(authentication, request);
    }
  }

  @Override
  public String toString() {
    return getClass().getName() + " [delegateStrategies = " + this.delegateStrategies + "]";
  }

}
