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

import infra.web.ServerHttpExchange;

/**
 * Implementations of this interface are capable of resolving the token value of a
 * {@link CsrfToken} from the provided {@code ServerHttpExchange}. Used by the
 * {@link CsrfFilter}.
 *
 * @author Steve Riesenberg
 * @see CsrfTokenRequestAttributeHandler
 */
@FunctionalInterface
public interface CsrfTokenRequestResolver {

  /**
   * Returns the token value resolved from the provided {@code ServerHttpExchange} and
   * {@link CsrfToken} or {@code null} if not available.
   *
   * @param request the {@code ServerHttpExchange} being processed
   * @param csrfToken the {@link CsrfToken} created by the {@link CsrfTokenRepository}
   * @return the token value resolved from the request
   */
  @Nullable String resolveCsrfTokenValue(ServerHttpExchange request, CsrfToken csrfToken);

}
