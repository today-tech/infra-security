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

package infra.security.web.session;

import java.io.IOException;

import infra.util.Assert;
import infra.security.access.AccessDeniedException;
import infra.security.web.access.AccessDeniedHandler;
import infra.web.ServerHttpExchange;

/**
 * An adapter of {@link InvalidSessionStrategy} to {@link AccessDeniedHandler}
 *
 * @author Rob Winch
 */
public final class InvalidSessionAccessDeniedHandler implements AccessDeniedHandler {

  private final InvalidSessionStrategy invalidSessionStrategy;

  /**
   * Creates a new instance
   *
   * @param invalidSessionStrategy the {@link InvalidSessionStrategy} to delegate to
   */
  public InvalidSessionAccessDeniedHandler(InvalidSessionStrategy invalidSessionStrategy) {
    Assert.notNull(invalidSessionStrategy, "invalidSessionStrategy is required");
    this.invalidSessionStrategy = invalidSessionStrategy;
  }

  @Override
  public void handle(ServerHttpExchange request, AccessDeniedException accessDeniedException) throws IOException {
    this.invalidSessionStrategy.onInvalidSessionDetected(request);
  }

}
