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

import infra.session.Session;
import infra.web.ServerHttpExchange;

/**
 * An API to allow changing the method in which the expected {@link CsrfToken} is
 * associated to the {@link ServerHttpExchange}. For example, it may be stored in
 * {@link Session}.
 *
 * @author Rob Winch
 * @author Steve Riesenberg
 * @see HttpSessionCsrfTokenRepository
 */
public interface CsrfTokenRepository {

  /**
   * Generates a {@link CsrfToken}
   *
   * @param context the {@link ServerHttpExchange} to use
   * @return the {@link CsrfToken} that was generated. Cannot be null.
   */
  CsrfToken generateToken(ServerHttpExchange context);

  /**
   * Saves the {@link CsrfToken} using the {@link ServerHttpExchange}
   * If the {@link CsrfToken} is null, it is the same as
   * deleting it.
   *
   * @param token the {@link CsrfToken} to save or null to delete
   * @param context the {@link ServerHttpExchange} to use
   */
  void saveToken(@Nullable CsrfToken token, ServerHttpExchange context);

  /**
   * Loads the expected {@link CsrfToken} from the {@link ServerHttpExchange}
   *
   * @param context the {@link ServerHttpExchange} to use
   * @return the {@link CsrfToken} or null if none exists
   */
  @Nullable CsrfToken loadToken(ServerHttpExchange context);

  /**
   * Defers loading the {@link CsrfToken} using the {@link ServerHttpExchange}
   * until it is needed by the application.
   * <p>
   * The returned {@link DeferredCsrfToken} is cached to allow subsequent calls to
   * {@link DeferredCsrfToken#get()} to return the same {@link CsrfToken} without the
   * cost of loading or generating the token again.
   *
   * @param context the {@link ServerHttpExchange} to use
   * @return a {@link DeferredCsrfToken} that will load the {@link CsrfToken}
   */
  default DeferredCsrfToken loadDeferredToken(ServerHttpExchange context) {
    return new RepositoryDeferredCsrfToken(this, context);
  }

}
