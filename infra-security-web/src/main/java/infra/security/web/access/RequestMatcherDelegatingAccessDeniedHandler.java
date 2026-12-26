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

package infra.security.web.access;

import java.util.LinkedHashMap;
import java.util.Map.Entry;

import infra.util.Assert;
import infra.security.access.AccessDeniedException;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.ServerHttpExchange;

/**
 * An {@link AccessDeniedHandler} that delegates to other {@link AccessDeniedHandler}
 * instances based upon the type of {@link ServerHttpExchange} passed into
 * {@link #handle(ServerHttpExchange, AccessDeniedException)}.
 *
 * @author Josh Cummings
 *
 */
public final class RequestMatcherDelegatingAccessDeniedHandler implements AccessDeniedHandler {

  private final LinkedHashMap<RequestMatcher, AccessDeniedHandler> handlers;

  private final AccessDeniedHandler defaultHandler;

  /**
   * Creates a new instance
   *
   * @param handlers a map of {@link RequestMatcher}s to {@link AccessDeniedHandler}s
   * that should be used. Each is considered in the order they are specified and only
   * the first {@link AccessDeniedHandler} is used.
   * @param defaultHandler the default {@link AccessDeniedHandler} that should be used
   * if none of the matchers match.
   */
  public RequestMatcherDelegatingAccessDeniedHandler(LinkedHashMap<RequestMatcher, AccessDeniedHandler> handlers,
          AccessDeniedHandler defaultHandler) {
    Assert.notEmpty(handlers, "handlers cannot be null or empty");
    Assert.notNull(defaultHandler, "defaultHandler is required");
    this.handlers = new LinkedHashMap<>(handlers);
    this.defaultHandler = defaultHandler;
  }

  @Override
  public void handle(ServerHttpExchange request, AccessDeniedException accessDeniedException) throws Exception {
    for (Entry<RequestMatcher, AccessDeniedHandler> entry : this.handlers.entrySet()) {
      RequestMatcher matcher = entry.getKey();
      if (matcher.matches(request)) {
        AccessDeniedHandler handler = entry.getValue();
        handler.handle(request, accessDeniedException);
        return;
      }
    }
    this.defaultHandler.handle(request, accessDeniedException);
  }

}
