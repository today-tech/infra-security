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

package infra.security.web.method.annotation;

import org.jspecify.annotations.Nullable;

import infra.security.web.csrf.CsrfToken;
import infra.web.ServerHttpExchange;
import infra.web.annotation.RestController;
import infra.web.handler.method.HandlerParameter;
import infra.web.handler.method.ParameterResolvingStrategy;

/**
 * Allows resolving the current {@link CsrfToken}. For example, the following
 * {@link RestController} will resolve the current {@link CsrfToken}:
 *
 * <pre>{@code
 * @RestController
 * public class MyController {
 *
 *     @MessageMapping("/im")
 *     public CsrfToken csrf(CsrfToken token) {
 *         return token;
 *     }
 * }
 * } </pre>
 *
 * @author Rob Winch
 * @author <a href="https://github.com/TAKETODAY">海子 Yang</a>
 */
public final class CsrfTokenArgumentResolver implements ParameterResolvingStrategy {

  @Override
  public boolean supportsParameter(HandlerParameter parameter) {
    return parameter.is(CsrfToken.class);
  }

  @Override
  public @Nullable Object resolveArgument(ServerHttpExchange context, HandlerParameter resolvable) {
    return context.getAttribute(CsrfToken.class.getName());
  }

}
