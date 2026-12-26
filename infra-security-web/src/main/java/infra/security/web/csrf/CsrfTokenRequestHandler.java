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

package infra.security.web.csrf;

import org.jspecify.annotations.Nullable;

import java.util.function.Supplier;

import infra.util.Assert;
import infra.web.ServerHttpExchange;

/**
 * A callback interface that is used to make the {@link CsrfToken} created by the
 * {@link CsrfTokenRepository} available as a request attribute. Implementations of this
 * interface may choose to perform additional tasks or customize how the token is made
 * available to the application through request attributes.
 *
 * @author Steve Riesenberg
 * @author Yoobin Yoon
 * @see CsrfTokenRequestAttributeHandler
 */
@FunctionalInterface
public interface CsrfTokenRequestHandler extends CsrfTokenRequestResolver {

  /**
   * Handles a request using a {@link CsrfToken}.
   *
   * @param request the {@code ServerHttpExchange} being handled
   * @param csrfToken the {@link CsrfToken} created by the {@link CsrfTokenRepository}
   */
  void handle(ServerHttpExchange request, Supplier<CsrfToken> csrfToken);

  @Override
  default @Nullable String resolveCsrfTokenValue(ServerHttpExchange request, CsrfToken csrfToken) {
    Assert.notNull(request, "request is required");
    Assert.notNull(csrfToken, "csrfToken is required");
    String actualToken = request.getHeader(csrfToken.getHeaderName());
    if (actualToken != null) {
      return actualToken;
    }
    CsrfTokenRequestHandlerLoggerHolder.logger.trace(
            "Did not find a CSRF token in the [{}] request header", csrfToken.getHeaderName());

    actualToken = request.getParameter(csrfToken.getParameterName());
    if (actualToken != null) {
      return actualToken;
    }
    CsrfTokenRequestHandlerLoggerHolder.logger.trace(
            "Did not find a CSRF token in the [{}] request parameter", csrfToken.getParameterName());

    return null;
  }

}
